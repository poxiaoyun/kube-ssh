// Package authn authenticates inbound SSH credentials.
package authn

import (
	"context"
	"fmt"
	"strings"

	"golang.org/x/crypto/ssh"
)

// ErrNotProvided is returned when an authenticator cannot make a decision.
// It lets callers chain authenticators without treating "not mine" as failure.
var ErrNotProvided = fmt.Errorf("no authentication provided")

// UserInfo is the stable identity returned by authentication.
// It describes the authenticated caller, not the Kubernetes pod/container
// target. In kube-ssh the raw SSH username is a target locator, not a human
// identity source.
type UserInfo struct {
	ID            string   `json:"id,omitempty"`
	Name          string   `json:"name,omitempty"`
	Email         string   `json:"email,omitempty"`
	EmailVerified bool     `json:"email_verified,omitempty"`
	Groups        []string `json:"groups,omitempty"`
}

// Method names the credential that authenticated a connection.
type Method string

const (
	// MethodPassword is a static password from configuration.
	MethodPassword Method = "password"
	// MethodPublicKey is a static authorized key from configuration.
	MethodPublicKey Method = "publickey"
	// MethodWebhook is an external authentication webhook.
	MethodWebhook Method = "webhook"
	// MethodAccessPassword is a password credential from an Access.
	MethodAccessPassword Method = "access-password"
	// MethodAccessPublicKey is a public key credential from an Access.
	MethodAccessPublicKey Method = "access-publickey"
	// MethodNodeAccessPassword is a password credential from a NodeAccess.
	MethodNodeAccessPassword Method = "nodeaccess-password"
	// MethodNodeAccessPublicKey is a public key credential from a NodeAccess.
	MethodNodeAccessPublicKey Method = "nodeaccess-publickey"
	// MethodAnonymous is the fallback identity for unauthenticated clients.
	MethodAnonymous Method = "anonymous"
)

// AuthenticateInfo is the authentication result: one credential's identity, the
// method that verified it, and the Access credential entry that verified it.
type AuthenticateInfo struct {
	User   UserInfo
	Method Method
	// AccessCredential names the Access credential entry that verified the
	// identity. It is empty when another identity source authenticated the
	// connection. The Access itself comes from the SSH locator.
	AccessCredential string
}

// AuthorizedKeyEntry associates a user identity with one OpenSSH authorized_keys line.
type AuthorizedKeyEntry struct {
	Subject   string
	PublicKey string
	Groups    []string
}

// PasswordEntry associates a user identity with a static password.
type PasswordEntry struct {
	Subject  string
	Password string
	Groups   []string
}

// ParseAuthorizedKeyEntry parses "subject=authorized_keys line".
func ParseAuthorizedKeyEntry(value string) (AuthorizedKeyEntry, error) {
	subject, publicKey, ok := strings.Cut(value, "=")
	if !ok || subject == "" || publicKey == "" {
		return AuthorizedKeyEntry{}, fmt.Errorf("authorized key must be subject=authorized_keys-line")
	}
	return AuthorizedKeyEntry{Subject: subject, PublicKey: publicKey}, nil
}

// ParsePasswordEntry parses "subject=password".
func ParsePasswordEntry(value string) (PasswordEntry, error) {
	subject, password, ok := strings.Cut(value, "=")
	if !ok || subject == "" || password == "" {
		return PasswordEntry{}, fmt.Errorf("password must be subject=password")
	}
	return PasswordEntry{Subject: subject, Password: password}, nil
}

// SSHAuthenticator validates SSH credentials and returns caller identity.
//
// The SSH username is a target locator, never a login name or identity source.
// An authenticator receives it only to select which target resource owns the
// credential; identity always comes from the credential entry, the external
// identity provider, or the certificate subject.
//
// Implementations must not decide whether the caller may access the resolved
// target or perform a shell/SFTP/forward operation. That belongs to target
// resolution and authorization. Returning ErrNotProvided means this
// authenticator cannot handle the credential and lets a chain try the next
// authenticator.
type SSHAuthenticator interface {
	// AuthenticateBasic validates a password presented for the SSH locator.
	// Implementations derive identity from the authenticated credential or an
	// external identity provider, never from the locator.
	AuthenticateBasic(ctx context.Context, locator, password string) (*AuthenticateInfo, error)
	// AuthenticatePublicKey validates a public key presented for the SSH
	// locator. Implementations may use the locator to select the target resource
	// whose credentials apply, but derive identity from the key.
	AuthenticatePublicKey(ctx context.Context, locator string, pubkey ssh.PublicKey) (*AuthenticateInfo, error)
}
