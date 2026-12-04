package node

import (
	"errors"
	"fmt"
	"net/http"

	"xiaoshiai.cn/kube-ssh/pkg/podssh/backend/cri"
)

var errUnauthenticated = errors.New("unauthenticated")

// peerAuthenticator verifies the caller before a stream reaches the node handlers.
type peerAuthenticator interface {
	Authenticate(*http.Request) error
}

func newPeerAuthenticator(options cri.AuthOptions) (peerAuthenticator, error) {
	options = options.WithDefaults()
	switch options.Mode {
	case cri.AuthModeOIDC, cri.AuthModeKubernetes:
		return newOIDCAuthenticator(options.OIDCSettings())
	case cri.AuthModeSigned:
		return newSignedAuthenticator(options.Signed)
	default:
		return nil, fmt.Errorf("node auth mode %q is invalid; use oidc, kubernetes, or signed", options.Mode)
	}
}
