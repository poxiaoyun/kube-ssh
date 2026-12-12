package accesspolicy

import (
	"context"
	"fmt"

	cryptossh "golang.org/x/crypto/ssh"
	"xiaoshiai.cn/kube-ssh/pkg/authn"
)

type Authenticator struct {
	matcher CredentialMatcher
}

func NewAuthenticator(matcher CredentialMatcher) *Authenticator {
	return &Authenticator{matcher: matcher}
}

func (a *Authenticator) AuthenticateBasic(ctx context.Context, locator, password string) (*authn.AuthenticateInfo, error) {
	if a == nil || a.matcher == nil {
		return nil, fmt.Errorf("access policy authenticator requires a credential matcher")
	}
	match, err := a.matcher.MatchPassword(ctx, locator, password)
	if err != nil {
		return nil, err
	}
	return &authn.AuthenticateInfo{
		User:             matchUser(match),
		Method:           authn.MethodAccessPassword,
		AccessCredential: match.Credential.Username,
	}, nil
}

func (a *Authenticator) AuthenticatePublicKey(ctx context.Context, locator string, pubkey cryptossh.PublicKey) (*authn.AuthenticateInfo, error) {
	if a == nil || a.matcher == nil {
		return nil, fmt.Errorf("access policy authenticator requires a credential matcher")
	}
	match, err := a.matcher.MatchPublicKey(ctx, locator, pubkey)
	if err != nil {
		return nil, err
	}
	return &authn.AuthenticateInfo{
		User:             matchUser(match),
		Method:           authn.MethodAccessPublicKey,
		AccessCredential: match.Credential.Username,
	}, nil
}
