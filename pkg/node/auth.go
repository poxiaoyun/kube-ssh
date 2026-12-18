package node

import (
	"errors"
	"fmt"
	"net/http"

	"xiaoshiai.cn/kube-ssh/pkg/node/client"
)

var errUnauthenticated = errors.New("unauthenticated")

// peerAuthenticator verifies the caller before a stream reaches the node handlers.
type peerAuthenticator interface {
	Authenticate(*http.Request) error
}

func newPeerAuthenticator(options nodeclient.AuthOptions) (peerAuthenticator, error) {
	options = options.WithDefaults()
	switch options.Mode {
	case nodeclient.AuthModeOIDC, nodeclient.AuthModeKubernetes:
		return newOIDCAuthenticator(options.OIDCSettings())
	case nodeclient.AuthModeSigned:
		return newSignedAuthenticator(options.Signed)
	default:
		return nil, fmt.Errorf("node auth mode %q is invalid; use oidc, kubernetes, or signed", options.Mode)
	}
}
