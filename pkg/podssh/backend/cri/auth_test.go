package cri_test

import (
	"crypto/ed25519"
	"crypto/rand"
	"strings"
	"testing"

	"xiaoshiai.cn/kube-ssh/pkg/podssh/backend/cri"
)

func TestParseSignedAuthorization(t *testing.T) {
	header := cri.SignedAuthScheme + " keyid=key-1,ts=1700000000,nonce=abc,sig=c2ln"
	credentials, err := cri.ParseSignedAuthorization(header)
	if err != nil {
		t.Fatalf("ParseSignedAuthorization() error = %v", err)
	}
	if credentials.KeyID != "key-1" || credentials.Timestamp != "1700000000" || credentials.Nonce != "abc" || credentials.Signature != "c2ln" {
		t.Fatalf("credentials = %#v", credentials)
	}
	for _, invalid := range []string{
		"Bearer token",
		cri.SignedAuthScheme + " keyid=key-1,ts=1700000000,nonce=abc",
		cri.SignedAuthScheme + " keyid=key-1,ts=1700000000,nonce=abc,sig=c2ln,extra=1",
		cri.SignedAuthScheme + " keyid=,ts=1700000000,nonce=abc,sig=c2ln",
	} {
		if _, err := cri.ParseSignedAuthorization(invalid); err == nil {
			t.Fatalf("ParseSignedAuthorization(%q) error = nil", invalid)
		}
	}
}

func TestSignedRequestStringBindsMethodAndURI(t *testing.T) {
	first := cri.SignedRequestString("POST", "/v1/exec/ns/pod/uid/c", "key", "1", "nonce")
	if !strings.Contains(first, "/v1/exec/ns/pod/uid/c") || !strings.Contains(first, cri.AuthScope) {
		t.Fatalf("signed string = %q", first)
	}
	if first == cri.SignedRequestString("GET", "/v1/exec/ns/pod/uid/c", "key", "1", "nonce") {
		t.Fatal("signed string does not bind the method")
	}
}

func TestSigningKeyIDIsStable(t *testing.T) {
	publicKey, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if cri.SigningKeyID(publicKey) != cri.SigningKeyID(publicKey) {
		t.Fatal("key ID is not stable")
	}
}

func TestKubernetesModeUsesClusterDefaults(t *testing.T) {
	options := cri.AuthOptions{
		Mode: cri.AuthModeKubernetes,
		OIDC: cri.OIDCAuthOptions{TokenFile: "token"},
	}
	settings := options.OIDCSettings()
	if settings.Audience != cri.DefaultOIDCAudience || settings.JWKSURL != cri.DefaultKubernetesJWKSURL {
		t.Fatalf("OIDCSettings() = %#v", settings)
	}
	if err := options.ValidateGateway(); err != nil {
		t.Fatalf("ValidateGateway() error = %v", err)
	}
	if err := options.ValidateNode(); err == nil {
		t.Fatal("ValidateNode() accepted a missing subject")
	}
	node := options
	node.OIDC.Subject = "system:serviceaccount:default:kube-ssh"
	if err := node.ValidateNode(); err != nil {
		t.Fatalf("ValidateNode() error = %v", err)
	}
}

func TestAuthOptionsValidation(t *testing.T) {
	if err := (cri.AuthOptions{}).ValidateGateway(); err != nil {
		t.Fatalf("ValidateGateway() rejected the default mode: %v", err)
	}
	if err := (cri.AuthOptions{}).ValidateNode(); err == nil {
		t.Fatal("ValidateNode() accepted a missing subject")
	}
	if err := (cri.AuthOptions{Mode: "mtls"}).ValidateGateway(); err == nil {
		t.Fatal("ValidateGateway() accepted an unknown mode")
	}
	if err := (cri.AuthOptions{Mode: cri.AuthModeSigned}).ValidateGateway(); err != nil {
		t.Fatalf("ValidateGateway() rejected signed defaults: %v", err)
	}
}
