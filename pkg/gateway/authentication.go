package gateway

import (
	"errors"
	"fmt"
	"log/slog"
	"slices"

	cryptossh "golang.org/x/crypto/ssh"
	"xiaoshiai.cn/kube-ssh/pkg/accesspolicy"
	"xiaoshiai.cn/kube-ssh/pkg/authn"
	"xiaoshiai.cn/kube-ssh/pkg/metrics"
	"xiaoshiai.cn/kube-ssh/pkg/target"
)

var errAuthenticationRejected = errors.New("permission denied")

type authenticationResultKey struct{}

// authenticationResult travels with the candidate's Permissions through
// x/crypto's public-key cache. A key probe never publishes connection identity.
type authenticationResult struct {
	info        *authn.AuthenticateInfo
	fingerprint string
	credential  string
	access      *target.Access
}

func (s *gateway) authenticationConfig(ctx *connectionState, enabled []string) *cryptossh.ServerConfig {
	var fingerprint string
	var reported bool
	finish := func(result *authenticationResult) (*cryptossh.Permissions, error) {
		s.recordAuthentication(ctx, result.credential, result.fingerprint, metrics.ResultSuccess, result.info, result.access, nil)
		reported = true
		if !s.acceptAuthenticated(ctx, result.info, result.access, result.fingerprint, result.credential) {
			return nil, errAuthenticationRejected
		}
		return &cryptossh.Permissions{ExtraData: map[any]any{authenticationResultKey{}: result}}, nil
	}
	locateAccess := func(conn cryptossh.ConnMetadata) (*target.Access, error) {
		access, provided, err := accesspolicy.Locate(ctx, s.accessPolicy, conn.User())
		if err != nil {
			slog.WarnContext(ctx, "locate access for SSH locator", "ssh_username", conn.User(), "err", err)
		}
		if err != nil || !provided {
			return nil, errAuthenticationRejected
		}
		return &access, nil
	}
	publicKey := func(conn cryptossh.ConnMetadata, key cryptossh.PublicKey) (*cryptossh.Permissions, error) {
		fingerprint, reported = cryptossh.FingerprintSHA256(key), false
		access, err := locateAccess(conn)
		if err != nil {
			return nil, err
		}
		info, err := s.authn.AuthenticatePublicKey(ctx, conn.User(), key)
		if err != nil {
			return nil, err
		}
		return &cryptossh.Permissions{ExtraData: map[any]any{
			authenticationResultKey{}: &authenticationResult{info: info, fingerprint: fingerprint, credential: metrics.CredentialPublicKey, access: access},
		}}, nil
	}
	password := func(conn cryptossh.ConnMetadata, value []byte) (*cryptossh.Permissions, error) {
		reported = false
		access, err := locateAccess(conn)
		if err != nil {
			return nil, err
		}
		info, err := s.authn.AuthenticateBasic(ctx, conn.User(), string(value))
		if err != nil {
			return nil, err
		}
		return finish(&authenticationResult{info: info, credential: metrics.CredentialPassword, access: access})
	}
	return &cryptossh.ServerConfig{
		// This only enables the guarded none callback. It must never return nil
		// error: the client still needs to complete one of the selected methods.
		NoClientAuth: true,
		NoClientAuthCallback: func(conn cryptossh.ConnMetadata) (*cryptossh.Permissions, error) {
			ctx.setMetadata(conn)
			next := cryptossh.ServerAuthCallbacks{}
			if slices.Contains(enabled, "publickey") {
				next.PublicKeyCallback = publicKey
			}
			if slices.Contains(enabled, "password") {
				next.PasswordCallback = password
			}
			if next.PublicKeyCallback == nil && next.PasswordCallback == nil {
				return nil, errAuthenticationRejected
			}
			return nil, &cryptossh.PartialSuccessError{Next: next}
		},
		VerifiedPublicKeyCallback: func(_ cryptossh.ConnMetadata, _ cryptossh.PublicKey, permissions *cryptossh.Permissions, _ string) (*cryptossh.Permissions, error) {
			result := permissions.ExtraData[authenticationResultKey{}].(*authenticationResult)
			return finish(result)
		},
		AuthLogCallback: func(conn cryptossh.ConnMetadata, method string, err error) {
			defer func() { reported = false }()
			if method == "none" || err == nil || reported {
				return
			}
			attemptFingerprint := ""
			if method == "publickey" {
				attemptFingerprint = fingerprint
			}
			s.recordAuthentication(ctx, method, attemptFingerprint, metrics.ResultRejected, nil, nil, err)
			s.metrics.AuthAttempt(method, metrics.ResultRejected)
			slog.WarnContext(ctx, "authentication rejected", "method", method, "ssh_username", conn.User(), "fingerprint", attemptFingerprint, "err", err)
		},
	}
}

func enabledAuthenticationMethods(methods []string) ([]string, error) {
	if methods == nil {
		methods = []string{"publickey", "password"}
	}
	if len(methods) == 0 {
		return nil, fmt.Errorf("authentication methods must contain at least one of publickey or password")
	}
	seen := make(map[string]bool, len(methods))
	for _, method := range methods {
		switch method {
		case "publickey", "password":
		default:
			return nil, fmt.Errorf("unsupported authentication method %q; use publickey or password", method)
		}
		if seen[method] {
			return nil, fmt.Errorf("duplicate authentication method %q", method)
		}
		seen[method] = true
	}
	return methods, nil
}
