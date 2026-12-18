package authn_test

import (
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"strings"
	"testing"

	cryptossh "golang.org/x/crypto/ssh"
	"xiaoshiai.cn/kube-ssh/pkg/authn"
)

func TestCredentialMatchingAndConflicts(t *testing.T) {
	rawPub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pub, err := cryptossh.NewPublicKey(rawPub)
	if err != nil {
		t.Fatal(err)
	}
	keyLine := strings.TrimSpace(string(cryptossh.MarshalAuthorizedKey(pub)))

	entries := []authn.CredentialEntry{
		{Username: "alice", Passwords: []string{"pw-a"}, PublicKeys: []string{keyLine}},
		{Username: "bob", Passwords: []string{"pw-b"}},
	}
	if err := authn.ValidateCredentialEntries("policy/test", entries); err != nil {
		t.Fatalf("ValidateCredentialEntries() error = %v", err)
	}
	idx, err := authn.MatchCredentialPassword("policy/test", entries, "pw-b")
	if err != nil || idx != 1 {
		t.Fatalf("MatchCredentialPassword() = (%d, %v), want (1, nil)", idx, err)
	}
	idx, err = authn.MatchCredentialPublicKey("policy/test", entries, pub)
	if err != nil || idx != 0 {
		t.Fatalf("MatchCredentialPublicKey() = (%d, %v), want (0, nil)", idx, err)
	}
	if _, err := authn.MatchCredentialPassword("policy/test", entries, "missing"); !errors.Is(err, authn.ErrNotProvided) {
		t.Fatalf("missing password error = %v, want ErrNotProvided", err)
	}

	conflicting := []authn.CredentialEntry{
		{Username: "alice", Passwords: []string{"same"}},
		{Username: "bob", Passwords: []string{"same"}},
	}
	if err := authn.ValidateCredentialEntries("policy/test", conflicting); err == nil {
		t.Fatal("ValidateCredentialEntries() accepted duplicate password across users")
	}
	if _, err := authn.MatchCredentialPassword("policy/test", conflicting, "same"); err == nil || errors.Is(err, authn.ErrNotProvided) {
		t.Fatalf("MatchCredentialPassword(conflict) = %v, want conflict error", err)
	}
}
