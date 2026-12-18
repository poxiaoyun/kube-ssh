package node

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/sync/singleflight"
	nodeclient "xiaoshiai.cn/kube-ssh/pkg/node/client"
)

const oidcRequestTimeout = 15 * time.Second

var supportedOIDCSigningAlgs = []string{
	oidc.RS256, oidc.RS384, oidc.RS512,
	oidc.ES256, oidc.ES384, oidc.ES512,
	oidc.PS256, oidc.PS384, oidc.PS512,
	oidc.EdDSA,
}

type oidcAuthenticator struct {
	issuer   string
	audience string
	subject  string
	client   *http.Client
	now      func() time.Time

	mu       sync.RWMutex
	verifier *oidc.IDTokenVerifier
	group    singleflight.Group
}

func newOIDCAuthenticator(options nodeclient.OIDCAuthOptions) (*oidcAuthenticator, error) {
	if options.Audience == "" || options.Subject == "" {
		return nil, errors.New("OIDC audience and subject are required")
	}
	if options.Issuer == "" && options.JWKSURL == "" {
		return nil, errors.New("OIDC issuer or JWKS URL is required")
	}
	httpClient, err := newOIDCHTTPClient(options)
	if err != nil {
		return nil, err
	}
	auth := &oidcAuthenticator{
		issuer:   options.Issuer,
		audience: options.Audience,
		subject:  options.Subject,
		client:   httpClient,
		now:      time.Now,
	}
	if options.JWKSURL != "" {
		keySet := oidc.NewRemoteKeySet(oidc.ClientContext(context.Background(), httpClient), options.JWKSURL)
		auth.verifier = oidc.NewVerifier(options.Issuer, keySet, &oidc.Config{
			ClientID:             options.Audience,
			SkipIssuerCheck:      options.Issuer == "",
			SupportedSigningAlgs: supportedOIDCSigningAlgs,
			Now:                  func() time.Time { return auth.now() },
		})
	}
	return auth, nil
}

func newOIDCHTTPClient(options nodeclient.OIDCAuthOptions) (*http.Client, error) {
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

func (a *oidcAuthenticator) validate(ctx context.Context, rawToken string) error {
	verifier, err := a.getVerifier(ctx)
	if err != nil {
		return err
	}
	idToken, err := verifier.Verify(oidc.ClientContext(ctx, a.client), rawToken)
	if err != nil {
		return fmt.Errorf("verify OIDC token: %w", err)
	}
	if idToken.Subject != a.subject {
		return fmt.Errorf("OIDC subject %q is not allowed", idToken.Subject)
	}
	return nil
}

func (a *oidcAuthenticator) getVerifier(ctx context.Context) (*oidc.IDTokenVerifier, error) {
	a.mu.RLock()
	v := a.verifier
	a.mu.RUnlock()
	if v != nil {
		return v, nil
	}
	result, err, _ := a.group.Do("provider", func() (any, error) {
		a.mu.RLock()
		if a.verifier != nil {
			defer a.mu.RUnlock()
			return a.verifier, nil
		}
		a.mu.RUnlock()

		discoverCtx, cancel := context.WithTimeout(oidc.ClientContext(context.WithoutCancel(ctx), a.client), oidcRequestTimeout)
		defer cancel()
		provider, err := oidc.NewProvider(discoverCtx, a.issuer)
		if err != nil {
			return nil, fmt.Errorf("discover OIDC provider %q: %w", a.issuer, err)
		}
		verifier := provider.Verifier(&oidc.Config{
			ClientID:             a.audience,
			SupportedSigningAlgs: supportedOIDCSigningAlgs,
			Now:                  func() time.Time { return a.now() },
		})
		a.mu.Lock()
		a.verifier = verifier
		a.mu.Unlock()
		return verifier, nil
	})
	if err != nil {
		return nil, err
	}
	return result.(*oidc.IDTokenVerifier), nil
}
