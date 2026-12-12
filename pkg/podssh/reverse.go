package podssh

import (
	"context"
	"errors"
	"io"
	"sync"
	"sync/atomic"
	"time"

	"github.com/hashicorp/yamux"
	"golang.org/x/crypto/ssh"
	wire "xiaoshiai.cn/kube-ssh/extension-protocol"
	"xiaoshiai.cn/kube-ssh/pkg/ioproxy"
	"xiaoshiai.cn/kube-ssh/pkg/metrics"
	"xiaoshiai.cn/kube-ssh/pkg/podssh/backend"
)

type reverseChannel struct {
	Type string
	Data []byte
}

type channelRoute func(metadata []byte) (reverseChannel, error)

// helperMux is one helper exec with its yamux session. The gateway opens the
// setup stream first: request listeners open further streams for accepted
// connections, and a subsystem carries its primary data on the setup stream.
type helperMux struct {
	process *helperProcess
	mux     *yamux.Session
	control *yamux.Stream
}

// openHelperMux starts one helper exec and exchanges the setup payload.
func (p *Protocol) openHelperMux(command []string, setup []byte) (*helperMux, []byte, error) {
	process := startHelper(p.ctx, p.backend, backend.HelperExecRequest{
		StreamRequest: backend.StreamRequest{Target: p.target, Stderr: io.Discard},
		Capability:    command[0],
		Command:       command,
	})
	mux, err := yamux.Client(process, wire.YamuxConfig())
	if err != nil {
		_ = process.Close()
		return nil, nil, err
	}
	helper := &helperMux{process: process, mux: mux}
	reply, err := helper.setup(setup)
	if err != nil {
		helper.abort()
		return nil, nil, err
	}
	return helper, reply, nil
}

// setup opens the setup stream and exchanges the initial payload.
func (m *helperMux) setup(payload []byte) ([]byte, error) {
	control, err := m.mux.OpenStream()
	if err != nil {
		return nil, err
	}
	m.control = control
	if err := wire.WritePayload(control, payload); err != nil {
		return nil, err
	}
	return wire.ReadReply(control)
}

// abort ends the exec immediately, including any open streams.
func (m *helperMux) abort() { _ = m.mux.Close() }

// reverseListener owns one request listener exec. Its setup stream acknowledges
// stopping the listener independently of the data streams that still need to
// drain.
type reverseListener struct {
	protocol *Protocol
	helper   *helperMux
	stopped  atomic.Bool
}

// openListener starts one request listener and exchanges its setup payload.
func (p *Protocol) openListener(command []string, setup []byte) (*reverseListener, []byte, error) {
	helper, reply, err := p.openHelperMux(command, setup)
	if err != nil {
		return nil, nil, err
	}
	return &reverseListener{protocol: p, helper: helper}, reply, nil
}

// abort ends the exec immediately, including any open data streams.
func (l *reverseListener) abort() { l.helper.abort() }

// stop prevents new relays and waits for the listener to close. If the helper
// fails to acknowledge the stop, abort reclaims the exec and all streams.
func (l *reverseListener) stop() error {
	l.stopped.Store(true)
	control := l.helper.control
	if err := control.Close(); err != nil {
		l.helper.abort()
		return err
	}
	_ = control.SetReadDeadline(time.Now().Add(l.protocol.extensionOptions.ListenerStopTimeout))
	var b [1]byte
	_, err := control.Read(b[:])
	if errors.Is(err, io.EOF) {
		return nil
	}
	l.helper.abort()
	if err == nil {
		err = errors.New("unexpected listener stop reply")
	}
	return err
}

// serve forwards accepted connections to the SSH client until the listener exec
// ends.
func (l *reverseListener) serve(conn ssh.Conn, route channelRoute) {
	defer l.helper.abort()
	var active sync.WaitGroup
	defer active.Wait()
	for {
		stream, err := l.helper.mux.AcceptStreamWithContext(l.protocol.ctx)
		if err != nil {
			return
		}
		if l.stopped.Load() {
			_ = stream.Close()
			continue
		}
		l.protocol.startStream(l.protocol.ctx, &active, conn, stream, route)
	}
}

// startStream starts one accepted stream under the reverse stream limit. The
// caller owns the wait group that tracks the stream.
func (p *Protocol) startStream(ctx context.Context, active *sync.WaitGroup, conn ssh.Conn, stream *yamux.Stream, route channelRoute) {
	select {
	case p.reverseSlots <- struct{}{}:
		active.Go(func() {
			defer func() { <-p.reverseSlots }()
			p.proxyStream(ctx, conn, stream, route)
		})
	default:
		_ = stream.Close()
	}
}

// proxyStream opens the SSH channel one stream announces and carries its bytes.
func (p *Protocol) proxyStream(ctx context.Context, conn ssh.Conn, stream *yamux.Stream, route channelRoute) {
	remote := wire.WrapYamuxStream(stream)
	defer remote.Close()
	metadata, err := wire.ReadPayload(remote)
	if err != nil {
		return
	}
	channel, err := route(metadata)
	if err != nil {
		_ = wire.WriteReply(remote, nil, err)
		return
	}
	ch, requests, err := conn.OpenChannel(channel.Type, channel.Data)
	if err != nil {
		_ = wire.WriteReply(remote, nil, err)
		return
	}
	defer ch.Close()
	go ssh.DiscardRequests(requests)
	if err := wire.WriteReply(remote, nil, nil); err != nil {
		return
	}
	_ = ioproxy.ProxyWithObserver(ctx, ch, remote, p.metrics, metrics.StreamKindSSHExtension,
		metrics.StreamDirectionClientToBackend, metrics.StreamDirectionBackendToClient)
}
