package node

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	jose "github.com/go-jose/go-jose/v4"
	"xiaoshiai.cn/kube-ssh/pkg/node/client"
)

func TestSignedAuthenticatorAcceptsFreshSignature(t *testing.T) {
	authenticator, publicKey, privateKey := newTestSignedAuthenticator(t)
	request := signedRequest(t, privateKey, "nonce-1", time.Now())
	if err := authenticator.Authenticate(request); err != nil {
		t.Fatalf("Authenticate() error = %v", err)
	}
	if nodeclient.SigningKeyID(publicKey) == "" {
		t.Fatal("key ID is empty")
	}
}

func TestSignedAuthenticatorRejectsReplay(t *testing.T) {
	authenticator, _, privateKey := newTestSignedAuthenticator(t)
	request := signedRequest(t, privateKey, "nonce-1", time.Now())
	if err := authenticator.Authenticate(request); err != nil {
		t.Fatalf("first Authenticate() error = %v", err)
	}
	replay := signedRequest(t, privateKey, "nonce-1", time.Now())
	if err := authenticator.Authenticate(replay); err == nil {
		t.Fatal("replayed request was accepted")
	}
}

func TestSignedAuthenticatorRejectsStaleTimestamp(t *testing.T) {
	authenticator, _, privateKey := newTestSignedAuthenticator(t)
	request := signedRequest(t, privateKey, "nonce-1", time.Now().Add(-2*time.Minute))
	if err := authenticator.Authenticate(request); err == nil {
		t.Fatal("stale request was accepted")
	}
}

func TestSignedAuthenticatorRejectsTamperedRequest(t *testing.T) {
	authenticator, _, privateKey := newTestSignedAuthenticator(t)
	request := signedRequest(t, privateKey, "nonce-1", time.Now())
	request.URL.RawQuery = "command=other"
	if err := authenticator.Authenticate(request); err == nil {
		t.Fatal("tampered request was accepted")
	}
}

func TestSignedAuthenticatorRejectsUnknownKey(t *testing.T) {
	authenticator, _, _ := newTestSignedAuthenticator(t)
	_, otherPrivateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	request := signedRequest(t, otherPrivateKey, "nonce-1", time.Now())
	if err := authenticator.Authenticate(request); err == nil {
		t.Fatal("unknown key was accepted")
	}
}

func newTestSignedAuthenticator(t *testing.T) (*signedAuthenticator, ed25519.PublicKey, ed25519.PrivateKey) {
	t.Helper()
	publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	encoded, err := x509.MarshalPKIXPublicKey(publicKey)
	if err != nil {
		t.Fatal(err)
	}
	publicKeyFile := filepath.Join(t.TempDir(), "public.pem")
	if err := os.WriteFile(publicKeyFile, pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: encoded}), 0o600); err != nil {
		t.Fatal(err)
	}
	authenticator, err := newSignedAuthenticator(nodeclient.SignedAuthOptions{PublicKeyFile: publicKeyFile})
	if err != nil {
		t.Fatal(err)
	}
	return authenticator, publicKey, privateKey
}

func signedRequest(t *testing.T, privateKey ed25519.PrivateKey, nonce string, now time.Time) *http.Request {
	t.Helper()
	request := httptest.NewRequest(http.MethodPost, "/v1/exec/default/app/uid-1/main?command=true", nil)
	timestamp := strconv.FormatInt(now.Unix(), 10)
	keyID := nodeclient.SigningKeyID(privateKey.Public().(ed25519.PublicKey))
	signature := ed25519.Sign(privateKey, []byte(nodeclient.SignedRequestString(request.Method, request.URL.RequestURI(), keyID, timestamp, nonce)))
	request.Header.Set("Authorization", nodeclient.SignedAuthScheme+" keyid="+keyID+",ts="+timestamp+",nonce="+nonce+",sig="+base64.RawURLEncoding.EncodeToString(signature))
	return request
}

func TestOIDCAuthenticatorValidatesToken(t *testing.T) {
	privateKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	var server *httptest.Server
	mux := http.NewServeMux()
	mux.HandleFunc("/jwks", func(w http.ResponseWriter, _ *http.Request) {
		set := jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{
			Key: &privateKey.PublicKey, KeyID: "test-key", Algorithm: string(jose.RS256), Use: "sig",
		}}}
		_ = json.NewEncoder(w).Encode(set)
	})
	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]string{"issuer": server.URL, "jwks_uri": server.URL + "/jwks"})
	})
	server = httptest.NewServer(mux)
	defer server.Close()

	authenticator, err := newOIDCAuthenticator(nodeclient.OIDCAuthOptions{
		Issuer: server.URL, Audience: "kube-ssh-node", Subject: "system:serviceaccount:default:kube-ssh",
	})
	if err != nil {
		t.Fatal(err)
	}
	claims := map[string]any{
		"iss": server.URL, "sub": "system:serviceaccount:default:kube-ssh",
		"aud": []string{"kube-ssh-node"}, "exp": time.Now().Add(time.Hour).Unix(), "iat": time.Now().Unix(),
	}
	token := signTestToken(t, privateKey, "test-key", claims)
	request := httptest.NewRequest(http.MethodPost, "/v1/exec/default/app/uid-1/main", nil)
	request.Header.Set("Authorization", "Bearer "+token)
	if err := authenticator.Authenticate(request); err != nil {
		t.Fatalf("Authenticate() error = %v", err)
	}

	kubernetesAuthenticator, err := newPeerAuthenticator(nodeclient.AuthOptions{
		Mode: nodeclient.AuthModeKubernetes,
		OIDC: nodeclient.OIDCAuthOptions{
			JWKSURL: server.URL + "/jwks", Audience: "kube-ssh-node", Subject: "system:serviceaccount:default:kube-ssh",
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := kubernetesAuthenticator.Authenticate(request); err != nil {
		t.Fatalf("kubernetes Authenticate() error = %v", err)
	}

	for name, mutate := range map[string]func(map[string]any){
		"wrong audience": func(claims map[string]any) { claims["aud"] = []string{"other"} },
		"wrong subject":  func(claims map[string]any) { claims["sub"] = "system:serviceaccount:default:other" },
		"expired":        func(claims map[string]any) { claims["exp"] = time.Now().Add(-2 * time.Minute).Unix() },
	} {
		t.Run(name, func(t *testing.T) {
			copied := map[string]any{}
			for key, value := range claims {
				copied[key] = value
			}
			mutate(copied)
			token := signTestToken(t, privateKey, "test-key", copied)
			request := httptest.NewRequest(http.MethodPost, "/v1/exec/default/app/uid-1/main", nil)
			request.Header.Set("Authorization", "Bearer "+token)
			if err := authenticator.Authenticate(request); err == nil {
				t.Fatal("invalid token was accepted")
			}
		})
	}
}

func TestOIDCAuthenticatorRejectsUnknownKey(t *testing.T) {
	privateKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(jose.JSONWebKeySet{})
	}))
	defer server.Close()
	authenticator, err := newOIDCAuthenticator(nodeclient.OIDCAuthOptions{
		JWKSURL: server.URL, Audience: "kube-ssh-node", Subject: "system:serviceaccount:default:kube-ssh",
	})
	if err != nil {
		t.Fatal(err)
	}
	token := signTestToken(t, privateKey, "unknown", map[string]any{
		"sub": "system:serviceaccount:default:kube-ssh", "aud": []string{"kube-ssh-node"}, "exp": time.Now().Add(time.Hour).Unix(),
	})
	request := httptest.NewRequest(http.MethodPost, "/v1/exec/default/app/uid-1/main", nil)
	request.Header.Set("Authorization", "Bearer "+token)
	if err := authenticator.Authenticate(request); err == nil {
		t.Fatal("unknown key was accepted")
	}
}

func signTestToken(t *testing.T, key *rsa.PrivateKey, keyID string, claims map[string]any) string {
	t.Helper()
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.RS256, Key: key}, (&jose.SignerOptions{}).WithHeader("kid", keyID))
	if err != nil {
		t.Fatal(err)
	}
	payload, err := json.Marshal(claims)
	if err != nil {
		t.Fatal(err)
	}
	object, err := signer.Sign(payload)
	if err != nil {
		t.Fatal(err)
	}
	token, err := object.CompactSerialize()
	if err != nil {
		t.Fatal(err)
	}
	return token
}
