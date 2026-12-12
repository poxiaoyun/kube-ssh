package backend

import (
	"context"
	"fmt"
	"strings"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"xiaoshiai.cn/kube-ssh/pkg/ioproxy"
)

// PortForward opens a Pod-local port through the Kubernetes port-forward
// transport. Hosts outside the Pod loopback use the extension dial path.
func (b *Executor) PortForward(ctx context.Context, req PortForwardRequest) (ioproxy.HalfCloser, error) {
	if req.Port == 0 || req.Port > 65535 {
		return nil, apierrors.NewBadRequest(fmt.Sprintf("invalid port %d", req.Port))
	}
	if !IsPodLoopbackHost(req.Host) {
		return nil, apierrors.NewBadRequest(fmt.Sprintf("host %q requires the extension dial path", req.Host))
	}
	return b.transport.PortForward(ctx, PodPortForwardRequest{Target: req.Target, Port: req.Port})
}

// IsPodLoopbackHost reports whether host identifies the Pod's own loopback.
func IsPodLoopbackHost(host string) bool {
	switch strings.ToLower(host) {
	case "", "localhost", "127.0.0.1", "::1":
		return true
	default:
		return false
	}
}
