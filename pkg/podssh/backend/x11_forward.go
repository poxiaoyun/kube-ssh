package backend

import (
	"context"
	"errors"
	"fmt"

	helperpkg "xiaoshiai.cn/kube-ssh/pkg/podssh/backend/helper"
	"xiaoshiai.cn/kube-ssh/pkg/target"
	"xiaoshiai.cn/kube-ssh/pkg/x11"
)

// X11Forward opens one target-local X11 display listener through a helper
// session. The helper session uses the connection context, so it survives
// session close until the forward is explicitly closed.
func (b *Executor) X11Forward(ctx context.Context, tgt *target.Target, request x11.Request) (x11.Forward, error) {
	session, err := b.startHelperSession(ctx, tgt, helperpkg.CapabilityX11Forward)
	if err != nil {
		return nil, err
	}
	forward, err := session.client.ListenX11(ctx, request)
	if err != nil {
		err = session.resolveClientError(err)
		_ = session.Close()
		return nil, fmt.Errorf("create helper x11 forward: %w", err)
	}
	return &x11Forward{helperSession: session, Forward: forward}, nil
}

type x11Forward struct {
	*helperSession
	x11.Forward
}

func (f *x11Forward) Close() error {
	return errors.Join(f.Forward.Close(), f.helperSession.Close())
}

var _ x11.Forward = (*x11Forward)(nil)
