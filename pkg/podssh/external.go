package podssh

import (
	"context"
	"errors"
	"fmt"
	"io"
	"sync"

	"github.com/hashicorp/yamux"
	"golang.org/x/crypto/ssh"
	wire "xiaoshiai.cn/kube-ssh/extension-protocol"
	"xiaoshiai.cn/kube-ssh/pkg/backend"
	"xiaoshiai.cn/kube-ssh/pkg/backend/helper"
	"xiaoshiai.cn/kube-ssh/pkg/extension"
	"xiaoshiai.cn/kube-ssh/pkg/ioproxy"
	"xiaoshiai.cn/kube-ssh/pkg/sshprotocol"
)

// externalEntry identifies one executable under an extension root.
type externalEntry struct {
	kind string
	name string
}

// externalSession is one negotiated external entry. Stdio mode uses process
// stdio directly; yamux mode has a helper mux for reverse streams.
type externalSession struct {
	process *helperProcess
	helper  *helperMux
	stream  ioproxy.HalfCloser
}

func (s *externalSession) abort() {
	if s.helper != nil {
		s.helper.abort()
	}
	_ = s.process.Close()
}

// openExtension starts one external entry, negotiates the stream mode, and
// exchanges the operation setup payload in that mode.
func (p *Protocol) openExtension(entry externalEntry, setup []byte) (*externalSession, []byte, error) {
	process := startHelper(p.ctx, p.backend, backend.HelperExecRequest{
		StreamRequest: backend.StreamRequest{Target: p.target, Stderr: io.Discard},
		Capability:    helper.CommandExecExtension,
		Command:       p.extensionCommand(entry.kind, entry.name),
	})
	mode, err := wire.Initiate(process, wire.Hello{
		Protocol: helper.ProtocolVersion,
		Kind:     entry.kind,
		Name:     entry.name,
	})
	if err != nil {
		_ = process.Close()
		return nil, nil, err
	}
	session := &externalSession{process: process, stream: process}
	switch mode {
	case wire.ModeStdio:
		reply, err := externalSetup(process, setup)
		if err != nil {
			session.abort()
			return nil, nil, err
		}
		return session, reply, nil
	case wire.ModeYamux:
		mux, err := yamux.Client(process, wire.YamuxConfig())
		if err != nil {
			_ = process.Close()
			return nil, nil, err
		}
		control, err := mux.OpenStream()
		if err != nil {
			_ = mux.Close()
			_ = process.Close()
			return nil, nil, err
		}
		stream := wire.WrapYamuxStream(control)
		session.helper = &helperMux{process: process, mux: mux, control: control}
		session.stream = stream
		reply, err := externalSetup(stream, setup)
		if err != nil {
			session.abort()
			return nil, nil, err
		}
		return session, reply, nil
	default:
		_ = process.Close()
		return nil, nil, fmt.Errorf("extension %s/%s selected unsupported stream mode %q", entry.kind, entry.name, mode)
	}
}

func externalSetup(stream ioproxy.HalfCloser, payload []byte) ([]byte, error) {
	if err := wire.WritePayload(stream, payload); err != nil {
		return nil, err
	}
	return wire.ReadReply(stream)
}

// runSubsystem runs one external subsystem entry. In stdio mode process stdio
// carries the subsystem; in yamux mode the first stream carries it and further
// extension-opened streams carry reverse channels.
func (p *Protocol) runSubsystem(s *serverSession, operation sshprotocol.Operation) (int, error) {
	if p.extensionOptions.Disabled {
		return 1, fmt.Errorf("unsupported subsystem %q", operation.Subsystem)
	}
	session, _, err := p.openExtension(externalEntry{kind: extension.KindSubsystems, name: operation.Subsystem}, nil)
	if err != nil {
		return 0, err
	}
	return p.serveSubsystem(s.ctx, s.conn, s.Channel, session)
}

func (p *Protocol) serveSubsystem(ctx context.Context, conn ssh.Conn, channel ssh.Channel, session *externalSession) (int, error) {
	stream := session.stream
	stop := context.AfterFunc(ctx, session.abort)
	defer stop()
	var tasks sync.WaitGroup
	if session.helper != nil {
		tasks.Go(func() { p.serveReverseStreams(ctx, conn, session.helper.mux) })
	}
	tasks.Go(func() {
		_, _ = io.Copy(stream, channel)
		_ = stream.CloseWrite()
	})
	_, copyErr := io.Copy(channel, stream)
	code, waitErr := session.process.Wait()
	session.abort()
	tasks.Wait()
	return code, errors.Join(copyErr, waitErr)
}

// serveReverseStreams serves the reverse channels an external entry opens after
// setup.
func (p *Protocol) serveReverseStreams(ctx context.Context, conn ssh.Conn, mux *yamux.Session) {
	var active sync.WaitGroup
	defer active.Wait()
	for {
		stream, err := mux.AcceptStreamWithContext(ctx)
		if err != nil {
			return
		}
		p.startStream(ctx, &active, conn, stream, externalReverse)
	}
}
