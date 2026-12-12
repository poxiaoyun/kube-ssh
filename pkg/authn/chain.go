package authn

import (
	"context"
	"errors"

	"golang.org/x/crypto/ssh"
)

// Chain tries authenticators in order and returns the first successful identity.
// An authenticator that does not handle the credential returns ErrNotProvided and
// the chain continues; any other error rejects the attempt. The gateway orders
// the chain as static public keys, static passwords, Access credentials, the
// external webhook, then anonymous.
type Chain struct {
	authenticators []SSHAuthenticator
}

func NewChain(authenticators ...SSHAuthenticator) *Chain {
	return &Chain{authenticators: authenticators}
}

func (c *Chain) AuthenticateBasic(ctx context.Context, username, password string) (*AuthenticateInfo, error) {
	for _, authenticator := range c.authenticators {
		info, err := authenticator.AuthenticateBasic(ctx, username, password)
		if err != nil {
			if !errors.Is(err, ErrNotProvided) {
				return nil, err
			}
			continue
		}
		return info, nil
	}
	return nil, ErrNotProvided
}

func (c *Chain) AuthenticatePublicKey(ctx context.Context, username string, pubkey ssh.PublicKey) (*AuthenticateInfo, error) {
	for _, authenticator := range c.authenticators {
		info, err := authenticator.AuthenticatePublicKey(ctx, username, pubkey)
		if err != nil {
			if !errors.Is(err, ErrNotProvided) {
				return nil, err
			}
			continue
		}
		return info, nil
	}
	return nil, ErrNotProvided
}
