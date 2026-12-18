package node

import (
	"crypto/ed25519"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"fmt"
	"net/http"
	"os"
	"strconv"
	"sync"
	"time"

	utilcache "k8s.io/apimachinery/pkg/util/cache"
	"xiaoshiai.cn/kube-ssh/pkg/node/client"
)

const (
	signedClockSkew      = time.Minute
	signedNonceTTL       = 2 * signedClockSkew
	signedNonceCacheSize = 4096
	signedMaxNonceLength = 128
)

type signedAuthenticator struct {
	keys   map[string]ed25519.PublicKey
	keyID  string
	now    func() time.Time
	skew   time.Duration
	nonces *nonceCache
}

func newSignedAuthenticator(options nodeclient.SignedAuthOptions) (*signedAuthenticator, error) {
	data, err := os.ReadFile(options.PublicKeyFile)
	if err != nil {
		return nil, fmt.Errorf("read node auth public key: %w", err)
	}
	keys := map[string]ed25519.PublicKey{}
	for len(data) > 0 {
		block, rest := pem.Decode(data)
		if block == nil {
			break
		}
		data = rest
		if block.Type != "PUBLIC KEY" {
			continue
		}
		parsed, err := x509.ParsePKIXPublicKey(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("parse node auth public key: %w", err)
		}
		publicKey, ok := parsed.(ed25519.PublicKey)
		if !ok {
			return nil, fmt.Errorf("node auth public key %q must be Ed25519", options.PublicKeyFile)
		}
		keys[nodeclient.SigningKeyID(publicKey)] = publicKey
	}
	if len(keys) == 0 {
		return nil, fmt.Errorf("node auth public key %q contains no Ed25519 keys", options.PublicKeyFile)
	}
	if options.KeyID != "" {
		if _, ok := keys[options.KeyID]; !ok {
			if len(keys) != 1 {
				return nil, fmt.Errorf("node auth public key %q has no key %q", options.PublicKeyFile, options.KeyID)
			}
			for _, publicKey := range keys {
				keys[options.KeyID] = publicKey
			}
		}
	}
	return &signedAuthenticator{
		keys: keys, keyID: options.KeyID, now: time.Now, skew: signedClockSkew,
		nonces: newNonceCache(signedNonceCacheSize),
	}, nil
}

func (a *signedAuthenticator) Authenticate(request *http.Request) error {
	credentials, err := nodeclient.ParseSignedAuthorization(request.Header.Get("Authorization"))
	if err != nil {
		return fmt.Errorf("%w: %w", errUnauthenticated, err)
	}
	if a.keyID != "" && credentials.KeyID != a.keyID {
		return fmt.Errorf("%w: key ID %q is not allowed", errUnauthenticated, credentials.KeyID)
	}
	publicKey, ok := a.keys[credentials.KeyID]
	if !ok {
		return fmt.Errorf("%w: key ID %q is not trusted", errUnauthenticated, credentials.KeyID)
	}
	timestamp, err := strconv.ParseInt(credentials.Timestamp, 10, 64)
	if err != nil {
		return fmt.Errorf("%w: timestamp is invalid", errUnauthenticated)
	}
	if delta := a.now().Sub(time.Unix(timestamp, 0)); delta > a.skew || delta < -a.skew {
		return fmt.Errorf("%w: timestamp is outside the allowed window", errUnauthenticated)
	}
	if len(credentials.Nonce) == 0 || len(credentials.Nonce) > signedMaxNonceLength {
		return fmt.Errorf("%w: nonce is invalid", errUnauthenticated)
	}
	signature, err := base64.RawURLEncoding.DecodeString(credentials.Signature)
	if err != nil || len(signature) != ed25519.SignatureSize {
		return fmt.Errorf("%w: signature is invalid", errUnauthenticated)
	}
	message := nodeclient.SignedRequestString(request.Method, request.URL.RequestURI(), credentials.KeyID, credentials.Timestamp, credentials.Nonce)
	if !ed25519.Verify(publicKey, []byte(message), signature) {
		return fmt.Errorf("%w: signature does not match the request", errUnauthenticated)
	}
	if !a.nonces.add(credentials.KeyID + "\x00" + credentials.Nonce) {
		return fmt.Errorf("%w: nonce was already used", errUnauthenticated)
	}
	return nil
}

type nonceCache struct {
	mu   sync.Mutex
	seen *utilcache.LRUExpireCache
}

func newNonceCache(size int) *nonceCache {
	return &nonceCache{seen: utilcache.NewLRUExpireCache(size)}
}

func (c *nonceCache) add(nonce string) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if _, ok := c.seen.Get(nonce); ok {
		return false
	}
	c.seen.Add(nonce, struct{}{}, signedNonceTTL)
	return true
}
