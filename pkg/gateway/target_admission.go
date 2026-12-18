package gateway

import (
	"context"
	"log/slog"

	cryptossh "golang.org/x/crypto/ssh"
	"xiaoshiai.cn/kube-ssh/pkg/accesspolicy"
	"xiaoshiai.cn/kube-ssh/pkg/authn"
	nodetarget "xiaoshiai.cn/kube-ssh/pkg/node/target"
	"xiaoshiai.cn/kube-ssh/pkg/target"
)

// locatedTarget captures the pre-authentication policy binding and permitted
// authenticator for one SSH username locator.
type locatedTarget struct {
	access        *target.Access
	nodeAccess    string
	authenticator authn.SSHAuthenticator
	isNode        bool
}

// locateTarget classifies sshUser once into a namespaced Access, cluster-scoped
// NodeAccess, or direct Node admission binding. Any invalid, disabled, or
// missing locator returns errAuthenticationRejected to avoid pre-auth oracles.
func (s *gateway) locateTarget(ctx context.Context, sshUser string) (locatedTarget, error) {
	if loc, isNode, err := nodetarget.ParseLocator(sshUser); isNode {
		if err != nil || !s.opts.NodeSSH.Enabled {
			return locatedTarget{}, errAuthenticationRejected
		}
		if loc.AccessName != "" {
			if s.nodeAccessPolicy == nil {
				return locatedTarget{}, errAuthenticationRejected
			}
			if _, err := s.nodeAccessPolicy.Get(ctx, loc.AccessName); err != nil {
				return locatedTarget{}, errAuthenticationRejected
			}
			return locatedTarget{
				nodeAccess:    loc.AccessName,
				authenticator: firstAuthenticator(s.nodeAccessAuthn, s.nodeAuthn, s.authn),
				isNode:        true,
			}, nil
		}
		return locatedTarget{
			authenticator: firstAuthenticator(s.nodeAuthn, s.authn),
			isNode:        true,
		}, nil
	}

	access, provided, err := accesspolicy.Locate(ctx, s.accessPolicy, sshUser)
	if err != nil {
		slog.WarnContext(ctx, "locate access for SSH locator", "ssh_username", sshUser, "err", err)
	}
	if err != nil || !provided {
		return locatedTarget{}, errAuthenticationRejected
	}
	return locatedTarget{
		access:        &access,
		authenticator: s.authn,
	}, nil
}

func (l locatedTarget) authenticatePublicKey(ctx context.Context, sshUser string, key cryptossh.PublicKey) (*authn.AuthenticateInfo, error) {
	info, err := l.authenticator.AuthenticatePublicKey(ctx, sshUser, key)
	if err != nil {
		return nil, err
	}
	if err := l.validateIdentity(info); err != nil {
		return nil, err
	}
	return info, nil
}

func (l locatedTarget) authenticatePassword(ctx context.Context, sshUser, password string) (*authn.AuthenticateInfo, error) {
	info, err := l.authenticator.AuthenticateBasic(ctx, sshUser, password)
	if err != nil {
		return nil, err
	}
	if err := l.validateIdentity(info); err != nil {
		return nil, err
	}
	return info, nil
}

func (l locatedTarget) validateIdentity(info *authn.AuthenticateInfo) error {
	if !l.isNode {
		return nil
	}
	switch info.Method {
	case authn.MethodAnonymous, authn.MethodAccessPublicKey, authn.MethodAccessPassword:
		return errAuthenticationRejected
	}
	if l.nodeAccess == "" && (info.Method == authn.MethodNodeAccessPublicKey || info.Method == authn.MethodNodeAccessPassword) {
		return errAuthenticationRejected
	}
	return nil
}

func firstAuthenticator(candidates ...authn.SSHAuthenticator) authn.SSHAuthenticator {
	for _, c := range candidates {
		if c != nil {
			return c
		}
	}
	return nil
}
