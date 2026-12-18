package nodeclient

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"fmt"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"
)

type requestSigner struct {
	key   ed25519.PrivateKey
	keyID string
	now   func() time.Time
	nonce func() (string, error)
}

func newRequestSigner(options SignedAuthOptions) (*requestSigner, error) {
	data, err := os.ReadFile(options.PrivateKeyFile)
	if err != nil {
		return nil, fmt.Errorf("read node auth signing key: %w", err)
	}
	block, _ := pem.Decode(data)
	if block == nil || block.Type != "PRIVATE KEY" {
		return nil, fmt.Errorf("node auth signing key %q must be a PKCS#8 PEM private key", options.PrivateKeyFile)
	}
	parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("parse node auth signing key: %w", err)
	}
	key, ok := parsed.(ed25519.PrivateKey)
	if !ok {
		return nil, fmt.Errorf("node auth signing key %q must be Ed25519", options.PrivateKeyFile)
	}
	keyID := options.KeyID
	if keyID == "" {
		keyID = SigningKeyID(key.Public().(ed25519.PublicKey))
	}
	if strings.ContainsAny(keyID, ", \t\n") {
		return nil, fmt.Errorf("node auth key ID %q contains a delimiter", keyID)
	}
	return &requestSigner{key: key, keyID: keyID, now: time.Now, nonce: randomNonce}, nil
}

func randomNonce() (string, error) {
	buffer := make([]byte, 16)
	if _, err := rand.Read(buffer); err != nil {
		return "", fmt.Errorf("generate request nonce: %w", err)
	}
	return base64.RawURLEncoding.EncodeToString(buffer), nil
}

func (s *requestSigner) wrapTransport(next http.RoundTripper) http.RoundTripper {
	if next == nil {
		next = http.DefaultTransport
	}
	return &signedRoundTripper{signer: s, next: next}
}

type signedRoundTripper struct {
	signer *requestSigner
	next   http.RoundTripper
}

func (t *signedRoundTripper) RoundTrip(request *http.Request) (*http.Response, error) {
	nonce, err := t.signer.nonce()
	if err != nil {
		return nil, err
	}
	timestamp := strconv.FormatInt(t.signer.now().Unix(), 10)
	signature := ed25519.Sign(t.signer.key, []byte(SignedRequestString(request.Method, request.URL.RequestURI(), t.signer.keyID, timestamp, nonce)))
	clone := request.Clone(request.Context())
	clone.Header.Set("Authorization", fmt.Sprintf("%s keyid=%s,ts=%s,nonce=%s,sig=%s",
		SignedAuthScheme, t.signer.keyID, timestamp, nonce, base64.RawURLEncoding.EncodeToString(signature)))
	return t.next.RoundTrip(clone)
}
