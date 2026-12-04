package node

import (
	"context"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"slices"
	"strings"
	"sync"
	"time"

	jose "github.com/go-jose/go-jose/v4"
	"golang.org/x/sync/singleflight"
	"xiaoshiai.cn/kube-ssh/pkg/podssh/backend/cri"
)

const (
	oidcCacheTTL       = 5 * time.Minute
	oidcRefreshCooloff = 5 * time.Second
	oidcClockSkew      = time.Minute
	oidcRequestTimeout = 15 * time.Second
	oidcMaxDocument    = 1 << 20
)

type oidcAuthenticator struct {
	issuer   string
	audience string
	subject  string
	keys     *jwksCache
	now      func() time.Time
	skew     time.Duration
}

func newOIDCAuthenticator(options cri.OIDCAuthOptions) (*oidcAuthenticator, error) {
	if options.Audience == "" || options.Subject == "" {
		return nil, errors.New("OIDC audience and subject are required")
	}
	if options.Issuer == "" && options.JWKSURL == "" {
		return nil, errors.New("OIDC issuer or JWKS URL is required")
	}
	client, err := newOIDCHTTPClient(options)
	if err != nil {
		return nil, err
	}
	now := time.Now
	cache := &jwksCache{
		client: client, issuer: options.Issuer, jwksURL: options.JWKSURL,
		ttl: oidcCacheTTL, cooloff: oidcRefreshCooloff, now: now,
	}
	return &oidcAuthenticator{
		issuer: options.Issuer, audience: options.Audience, subject: options.Subject,
		keys: cache, now: now, skew: oidcClockSkew,
	}, nil
}

func newOIDCHTTPClient(options cri.OIDCAuthOptions) (*http.Client, error) {
	tlsConfig := &tls.Config{MinVersion: tls.VersionTLS12}
	if options.CAFile != "" {
		contents, err := os.ReadFile(options.CAFile)
		if err != nil {
			return nil, fmt.Errorf("read OIDC CA bundle: %w", err)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(contents) {
			return nil, fmt.Errorf("OIDC CA bundle %q contains no certificates", options.CAFile)
		}
		tlsConfig.RootCAs = pool
	}
	var transport http.RoundTripper = &http.Transport{TLSClientConfig: tlsConfig}
	if options.JWKSTokenFile != "" {
		transport = &bearerFileTransport{tokenFile: options.JWKSTokenFile, next: transport}
	}
	return &http.Client{Transport: transport, Timeout: oidcRequestTimeout}, nil
}

type bearerFileTransport struct {
	tokenFile string
	next      http.RoundTripper
}

func (t *bearerFileTransport) RoundTrip(request *http.Request) (*http.Response, error) {
	token, err := os.ReadFile(t.tokenFile)
	if err != nil {
		return nil, fmt.Errorf("read JWKS bearer token: %w", err)
	}
	clone := request.Clone(request.Context())
	clone.Header.Set("Authorization", "Bearer "+strings.TrimSpace(string(token)))
	return t.next.RoundTrip(clone)
}

func (a *oidcAuthenticator) Authenticate(request *http.Request) error {
	token, ok := bearerToken(request.Header.Get("Authorization"))
	if !ok {
		return errUnauthenticated
	}
	if err := a.validate(request.Context(), token); err != nil {
		return fmt.Errorf("%w: %w", errUnauthenticated, err)
	}
	return nil
}

func bearerToken(value string) (string, bool) {
	scheme, token, ok := strings.Cut(strings.TrimSpace(value), " ")
	if !ok || !strings.EqualFold(scheme, "Bearer") {
		return "", false
	}
	token = strings.TrimSpace(token)
	return token, token != ""
}

func (a *oidcAuthenticator) validate(ctx context.Context, token string) error {
	signed, err := jose.ParseSigned(token, []jose.SignatureAlgorithm{jose.RS256})
	if err != nil {
		return fmt.Errorf("parse OIDC token: %w", err)
	}
	if len(signed.Signatures) != 1 {
		return errors.New("OIDC token must carry exactly one signature")
	}
	keyID := signed.Signatures[0].Header.KeyID
	if keyID == "" {
		return errors.New("OIDC token has no key ID")
	}
	keys, err := a.keys.keysFor(ctx, keyID)
	if err != nil {
		return err
	}
	var payload []byte
	verified := false
	for _, key := range keys {
		if key.Use != "" && key.Use != "sig" {
			continue
		}
		if key.Algorithm != "" && key.Algorithm != string(jose.RS256) {
			continue
		}
		if _, ok := key.Key.(*rsa.PublicKey); !ok {
			continue
		}
		if payload, err = signed.Verify(key.Key); err == nil {
			verified = true
			break
		}
	}
	if !verified {
		return errors.New("OIDC token signature is invalid")
	}
	var claims oidcClaims
	if err := json.Unmarshal(payload, &claims); err != nil {
		return fmt.Errorf("decode OIDC claims: %w", err)
	}
	return a.validateClaims(claims)
}

type oidcClaims struct {
	Issuer    string   `json:"iss"`
	Subject   string   `json:"sub"`
	Audience  audience `json:"aud"`
	Expiry    int64    `json:"exp"`
	NotBefore int64    `json:"nbf"`
	IssuedAt  int64    `json:"iat"`
}

type audience []string

func (a *audience) UnmarshalJSON(data []byte) error {
	var single string
	if err := json.Unmarshal(data, &single); err == nil {
		*a = audience{single}
		return nil
	}
	var multiple []string
	if err := json.Unmarshal(data, &multiple); err != nil {
		return err
	}
	*a = audience(multiple)
	return nil
}

func (a *oidcAuthenticator) validateClaims(claims oidcClaims) error {
	if a.issuer != "" && claims.Issuer != a.issuer {
		return fmt.Errorf("OIDC issuer %q is not trusted", claims.Issuer)
	}
	if !slices.Contains(claims.Audience, a.audience) {
		return fmt.Errorf("OIDC audience %v does not contain %q", []string(claims.Audience), a.audience)
	}
	if claims.Subject != a.subject {
		return fmt.Errorf("OIDC subject %q is not allowed", claims.Subject)
	}
	now := a.now()
	if claims.Expiry == 0 {
		return errors.New("OIDC token has no expiry")
	}
	if !now.Before(time.Unix(claims.Expiry, 0).Add(a.skew)) {
		return errors.New("OIDC token is expired")
	}
	if claims.NotBefore != 0 && now.Add(a.skew).Before(time.Unix(claims.NotBefore, 0)) {
		return errors.New("OIDC token is not valid yet")
	}
	if claims.IssuedAt != 0 && now.Add(a.skew).Before(time.Unix(claims.IssuedAt, 0)) {
		return errors.New("OIDC token was issued in the future")
	}
	return nil
}

type jwksCache struct {
	client  *http.Client
	issuer  string
	jwksURL string
	ttl     time.Duration
	cooloff time.Duration
	now     func() time.Time
	group   singleflight.Group

	mu          sync.RWMutex
	keys        *jose.JSONWebKeySet
	fetchedAt   time.Time
	attemptedAt time.Time
	resolvedURL string
}

func (c *jwksCache) keysFor(ctx context.Context, keyID string) ([]jose.JSONWebKey, error) {
	keys, fresh, ok := c.lookup(keyID)
	if ok && fresh {
		return keys, nil
	}
	if err := c.refresh(ctx); err != nil && !ok {
		return nil, err
	}
	keys, _, ok = c.lookup(keyID)
	if !ok {
		return nil, fmt.Errorf("OIDC key ID %q is not trusted", keyID)
	}
	return keys, nil
}

func (c *jwksCache) lookup(keyID string) ([]jose.JSONWebKey, bool, bool) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	if c.keys == nil {
		return nil, false, false
	}
	keys := c.keys.Key(keyID)
	fresh := c.now().Sub(c.fetchedAt) < c.ttl
	return keys, fresh, len(keys) > 0
}

func (c *jwksCache) refresh(ctx context.Context) error {
	c.mu.RLock()
	fresh := c.keys != nil && c.now().Sub(c.fetchedAt) < c.ttl
	cooling := !c.attemptedAt.IsZero() && c.now().Sub(c.attemptedAt) < c.cooloff
	c.mu.RUnlock()
	if fresh || cooling {
		return nil
	}
	refreshCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), oidcRequestTimeout)
	defer cancel()
	_, err, _ := c.group.Do("jwks", func() (any, error) {
		c.mu.RLock()
		fresh := c.keys != nil && c.now().Sub(c.fetchedAt) < c.ttl
		c.mu.RUnlock()
		if fresh {
			return nil, nil
		}
		c.mu.Lock()
		c.attemptedAt = c.now()
		c.mu.Unlock()
		url, err := c.resolveURL(refreshCtx)
		if err != nil {
			return nil, err
		}
		var set jose.JSONWebKeySet
		if err := c.getJSON(refreshCtx, url, &set); err != nil {
			return nil, err
		}
		c.mu.Lock()
		c.keys = &set
		c.fetchedAt = c.now()
		c.mu.Unlock()
		return nil, nil
	})
	if err != nil {
		slog.Warn("refresh node auth JWKS", "error", err)
	}
	return err
}

func (c *jwksCache) resolveURL(ctx context.Context) (string, error) {
	c.mu.RLock()
	resolved := c.resolvedURL
	c.mu.RUnlock()
	if resolved != "" {
		return resolved, nil
	}
	if c.jwksURL != "" {
		return c.jwksURL, nil
	}
	documentURL := strings.TrimSuffix(c.issuer, "/") + "/.well-known/openid-configuration"
	var document oidcDiscovery
	if err := c.getJSON(ctx, documentURL, &document); err != nil {
		return "", err
	}
	if c.issuer != "" && document.Issuer != c.issuer {
		return "", fmt.Errorf("OIDC discovery issuer %q does not match %q", document.Issuer, c.issuer)
	}
	if document.JWKSURI == "" {
		return "", errors.New("OIDC discovery has no JWKS URI")
	}
	c.mu.Lock()
	c.resolvedURL = document.JWKSURI
	c.mu.Unlock()
	return document.JWKSURI, nil
}

type oidcDiscovery struct {
	Issuer  string `json:"issuer"`
	JWKSURI string `json:"jwks_uri"`
}

func (c *jwksCache) getJSON(ctx context.Context, url string, target any) error {
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return fmt.Errorf("create node auth request: %w", err)
	}
	response, err := c.client.Do(request)
	if err != nil {
		return fmt.Errorf("GET %s: %w", url, err)
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return fmt.Errorf("GET %s: %s", url, response.Status)
	}
	if err := json.NewDecoder(io.LimitReader(response.Body, oidcMaxDocument)).Decode(target); err != nil {
		return fmt.Errorf("decode %s: %w", url, err)
	}
	return nil
}
