package podssh

import (
	"context"
	"errors"
	"log/slog"
	"sync"

	cryptossh "golang.org/x/crypto/ssh"
	"xiaoshiai.cn/kube-ssh/pkg/ioproxy"
	"xiaoshiai.cn/kube-ssh/pkg/metrics"
	"xiaoshiai.cn/kube-ssh/pkg/sshprotocol"
	"xiaoshiai.cn/kube-ssh/pkg/x11"
)

type sessionX11Forward struct {
	conn    cryptossh.Conn
	forward x11.Forward
	finish  sshprotocol.FinishOperation
	// ctx is the session context. It stops Accept when the session closes.
	ctx context.Context

	tasks sync.WaitGroup
	done  chan struct{}

	stopOnce  sync.Once
	closeOnce sync.Once
}

func (f *sessionX11Forward) Display() string { return f.forward.Display() }

func (f *sessionX11Forward) XauthorityPath() string { return f.forward.XauthorityPath() }

// StopAccepting stops new X11 connections while leaving active streams alive.
// The helper RPC runs in the background so session teardown never waits on a
// broken helper connection.
func (f *sessionX11Forward) StopAccepting() {
	f.stopOnce.Do(func() {
		go func() { _ = f.forward.StopAccepting() }()
	})
}

// Close releases the forward and waits for serveX11 to finish.
func (f *sessionX11Forward) Close() {
	f.closeOnce.Do(func() {
		_ = f.forward.Close()
		<-f.done
	})
}

func (p *Protocol) serveX11(state *sessionX11Forward) {
	result := sshprotocol.OperationResult{X11Display: state.forward.Display()}
	defer close(state.done)
	defer func() { state.finish(result) }()
	defer p.forwards.RemoveX11Forward(state)
	defer func() { _ = state.forward.Close() }()

	for {
		stream, origin, err := state.forward.Accept(state.ctx)
		if err != nil {
			switch {
			case p.ctx.Err() != nil:
				result.Err = p.ctx.Err()
			case state.ctx.Err() != nil:
				// The session is closing; active streams continue below.
			case errors.Is(err, x11.ErrStopped):
				// StopAccepting is the normal listener shutdown path.
			default:
				result.Err = err
				slog.WarnContext(p.ctx, "x11 accept failed", "err", err)
			}
			break
		}
		state.tasks.Go(func() {
			p.proxyX11Connection(p.ctx, state.conn, stream, origin)
		})
	}
	state.tasks.Wait()
}

func (p *Protocol) proxyX11Connection(ctx context.Context, conn cryptossh.Conn, stream x11.Stream, origin x11.Origin) {
	payload := cryptossh.Marshal(&x11ChannelData{
		OriginHost: origin.Host,
		OriginPort: origin.Port,
	})
	channel, requests, err := conn.OpenChannel(sshprotocol.ChannelX11, payload)
	if err != nil {
		_ = stream.Close()
		slog.WarnContext(ctx, "open x11 channel failed", "err", err)
		return
	}
	go cryptossh.DiscardRequests(requests)
	_ = ioproxy.ProxyWithObserver(
		ctx,
		channel,
		stream,
		p.metrics,
		metrics.StreamKindX11,
		metrics.StreamDirectionClientToBackend,
		metrics.StreamDirectionBackendToClient,
	)
}

type x11ChannelData struct {
	OriginHost string
	OriginPort uint32
}
