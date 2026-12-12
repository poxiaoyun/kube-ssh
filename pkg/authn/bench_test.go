package authn

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"fmt"
	"strings"
	"testing"

	cryptossh "golang.org/x/crypto/ssh"
)

func BenchmarkStaticPassword(b *testing.B) {
	for _, size := range []int{1, 10, 100} {
		b.Run(fmt.Sprintf("entries-%d", size), func(b *testing.B) {
			entries := make([]PasswordEntry, size)
			for i := range entries {
				entries[i] = PasswordEntry{Subject: fmt.Sprintf("user-%d", i), Password: fmt.Sprintf("secret-%d", i)}
			}
			authenticator, err := NewStaticPasswordAuthenticator(entries)
			if err != nil {
				b.Fatal(err)
			}
			last := entries[size-1].Password
			b.ReportAllocs()
			for b.Loop() {
				if _, err := authenticator.AuthenticateBasic(context.Background(), "default.notebook", last); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

func BenchmarkStaticPublicKey(b *testing.B) {
	for _, size := range []int{1, 10, 100} {
		b.Run(fmt.Sprintf("entries-%d", size), func(b *testing.B) {
			entries := make([]AuthorizedKeyEntry, size)
			var last cryptossh.PublicKey
			for i := range entries {
				publicKey, _, err := ed25519.GenerateKey(rand.Reader)
				if err != nil {
					b.Fatal(err)
				}
				last, err = cryptossh.NewPublicKey(publicKey)
				if err != nil {
					b.Fatal(err)
				}
				entries[i] = AuthorizedKeyEntry{
					Subject:   fmt.Sprintf("user-%d", i),
					PublicKey: strings.TrimSpace(string(cryptossh.MarshalAuthorizedKey(last))),
				}
			}
			authenticator, err := NewStaticPublicKeyAuthenticator(entries)
			if err != nil {
				b.Fatal(err)
			}
			b.ReportAllocs()
			for b.Loop() {
				if _, err := authenticator.AuthenticatePublicKey(context.Background(), "default.notebook", last); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

func BenchmarkChainStaticCredentials(b *testing.B) {
	passwordEntries := []PasswordEntry{{Subject: "alice", Password: "secret"}}
	publicKey, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		b.Fatal(err)
	}
	key, err := cryptossh.NewPublicKey(publicKey)
	if err != nil {
		b.Fatal(err)
	}
	password, err := NewStaticPasswordAuthenticator(passwordEntries)
	if err != nil {
		b.Fatal(err)
	}
	publicKeyAuthenticator, err := NewStaticPublicKeyAuthenticator([]AuthorizedKeyEntry{{
		Subject:   "alice",
		PublicKey: strings.TrimSpace(string(cryptossh.MarshalAuthorizedKey(key))),
	}})
	if err != nil {
		b.Fatal(err)
	}
	chain := NewChain(password, publicKeyAuthenticator)
	b.ReportAllocs()
	for b.Loop() {
		if _, err := chain.AuthenticateBasic(context.Background(), "default.notebook", "secret"); err != nil {
			b.Fatal(err)
		}
	}
}
