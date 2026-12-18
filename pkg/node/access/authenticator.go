package nodeaccess

import (
	"context"

	cryptossh "golang.org/x/crypto/ssh"
	"xiaoshiai.cn/kube-ssh/pkg/authn"
)

// Authenticator verifies SSH credentials declared on a cluster-scoped
// NodeAccess selected by a node+<nodeAccess>~<nodeName> locator.
type Authenticator struct {
	cache *PolicyCache
}

// NewAuthenticator constructs a NodeAccess SSHAuthenticator.
func NewAuthenticator(cache *PolicyCache) *Authenticator {
	return &Authenticator{cache: cache}
}

// AuthenticateBasic matches a password token against the located NodeAccess.
func (a *Authenticator) AuthenticateBasic(ctx context.Context, locator, password string) (*authn.AuthenticateInfo, error) {
	match, err := a.cache.MatchPassword(ctx, locator, password)
	if err != nil {
		return nil, err
	}
	return &authn.AuthenticateInfo{
		User:             matchUser(match),
		Method:           authn.MethodNodeAccessPassword,
		AccessCredential: match.Credential.Username,
	}, nil
}

// AuthenticatePublicKey matches a public key against the located NodeAccess.
func (a *Authenticator) AuthenticatePublicKey(ctx context.Context, locator string, pubkey cryptossh.PublicKey) (*authn.AuthenticateInfo, error) {
	match, err := a.cache.MatchPublicKey(ctx, locator, pubkey)
	if err != nil {
		return nil, err
	}
	return &authn.AuthenticateInfo{
		User:             matchUser(match),
		Method:           authn.MethodNodeAccessPublicKey,
		AccessCredential: match.Credential.Username,
	}, nil
}

func matchUser(match *CredentialMatch) authn.UserInfo {
	cred := match.Credential
	return authn.UserInfo{
		ID:     cred.UID,
		Name:   cred.Username,
		Groups: append([]string(nil), cred.Groups...),
	}
}
