package podssh

import (
	"bytes"
	"context"
	"fmt"
	"log/slog"
	"maps"
	"math"
	"slices"
	"sync"

	"github.com/anmitsu/go-shlex"
	cryptossh "golang.org/x/crypto/ssh"
	"xiaoshiai.cn/kube-ssh/pkg/backend/helper"
	"xiaoshiai.cn/kube-ssh/pkg/extension"
	"xiaoshiai.cn/kube-ssh/pkg/sshprotocol"
)

func (p *Protocol) handleSessionChannel(conn cryptossh.Conn, newChan cryptossh.NewChannel) {
	channel, requests, err := newChan.Accept()
	if err != nil {
		return
	}
	ServeRequests(p, conn, channel, requests)
}

// ServeRequests owns one session's lifecycle: it initializes the session,
// serves its requests, and closes everything the session started.
func ServeRequests(protocol *Protocol, conn cryptossh.Conn, channel cryptossh.Channel, requests <-chan *cryptossh.Request) {
	ctx, cancel := context.WithCancel(protocol.ctx)
	session := &serverSession{Channel: channel, protocol: protocol, conn: conn, ctx: ctx, cancel: cancel}
	defer session.release()
	for {
		select {
		case <-session.ctx.Done():
			return
		case request, ok := <-requests:
			if !ok {
				return
			}
			session.handleRequest(request)
		}
	}
}

// release ends everything the session started. Cancelling first stops running
// executions before their tasks are awaited; listeners then stop accepting
// while their accepted streams drain.
func (s *serverSession) release() {
	s.cancel()
	for _, started := range s.listeners {
		_ = started.listener.stop()
	}
	if s.winch != nil {
		close(s.winch)
	}
	s.tasks.Wait()
	_ = s.Close()
}

// sessionListener records one request listener started for the session.
type sessionListener struct {
	requestType string
	listener    *reverseListener
}

// serverSession owns one SSH session channel, the operation started on it, and
// its request listeners. The request loop records parameters until the session
// starts; afterwards only resize requests change its state.
type serverSession struct {
	cryptossh.Channel
	protocol *Protocol
	conn     cryptossh.Conn
	ctx      context.Context
	cancel   context.CancelFunc
	tasks    sync.WaitGroup

	started     bool
	pty         *PTY
	winch       chan Window
	env         []string
	rawCmd      string
	requestType string
	subsystem   string

	extensionEnv map[string]string
	listeners    []sessionListener
}

func (s *serverSession) Write(p []byte) (int, error) {
	if s.pty == nil {
		return s.Channel.Write(p)
	}
	size := len(p)
	p = bytes.ReplaceAll(p, []byte{'\n'}, []byte{'\r', '\n'})
	p = bytes.ReplaceAll(p, []byte{'\r', '\r', '\n'}, []byte{'\r', '\n'})
	n, err := s.Channel.Write(p)
	return min(n, size), err
}

func (s *serverSession) handleRequest(request *cryptossh.Request) {
	switch request.Type {
	case sshprotocol.RequestShell, sshprotocol.RequestExec, sshprotocol.RequestSubsystem:
		s.startRequest(request)
	case sshprotocol.RequestEnvironment:
		s.handleEnvRequest(request)
	case sshprotocol.RequestPTY:
		s.handlePTYRequest(request)
	case sshprotocol.RequestWindowChange:
		s.handleWindowChangeRequest(request)
	case sshprotocol.RequestAgentForward:
		s.handleAgentForwardRequest(request)
	case sshprotocol.RequestX11:
		s.handleX11ForwardRequest(request)
	default:
		s.handleExtensionRequest(request)
	}
}

// startRequest accepts the session operation and runs it in its own task. A
// denied operation is reported through stderr and the exit status, matching
// shell and exec behavior.
func (s *serverSession) startRequest(request *cryptossh.Request) {
	if s.started {
		_ = request.Reply(false, nil)
		return
	}
	switch request.Type {
	case sshprotocol.RequestShell:
		if len(request.Payload) != 0 {
			_ = request.Reply(false, nil)
			return
		}
	case sshprotocol.RequestExec:
		var payload struct{ Value string }
		if cryptossh.Unmarshal(request.Payload, &payload) != nil {
			_ = request.Reply(false, nil)
			return
		}
		s.rawCmd = payload.Value
	case sshprotocol.RequestSubsystem:
		var payload struct{ Value string }
		if cryptossh.Unmarshal(request.Payload, &payload) != nil {
			_ = request.Reply(false, nil)
			return
		}
		s.subsystem = payload.Value
	}
	s.started = true
	s.requestType = request.Type
	if err := request.Reply(true, nil); err != nil {
		return
	}
	s.tasks.Go(func() { _ = s.exit(s.protocol.handleSession(s)) })
}

func (s *serverSession) handleEnvRequest(request *cryptossh.Request) {
	var payload struct{ Key, Value string }
	if s.started || cryptossh.Unmarshal(request.Payload, &payload) != nil {
		_ = request.Reply(false, nil)
		return
	}
	s.env = append(s.env, fmt.Sprintf("%s=%s", payload.Key, payload.Value))
	_ = request.Reply(true, nil)
}

func (s *serverSession) handlePTYRequest(request *cryptossh.Request) {
	if s.started || s.pty != nil {
		_ = request.Reply(false, nil)
		return
	}
	var payload struct {
		Term                                   string
		Width, Height, PixelWidth, PixelHeight uint32
		Modes                                  string
	}
	if cryptossh.Unmarshal(request.Payload, &payload) != nil || payload.Width > math.MaxUint16 || payload.Height > math.MaxUint16 {
		_ = request.Reply(false, nil)
		return
	}
	s.pty = &PTY{Term: payload.Term, Window: Window{Width: int(payload.Width), Height: int(payload.Height)}}
	// The initial size comes from pty; this queue contains only later changes.
	s.winch = make(chan Window, 1)
	_ = request.Reply(true, nil)
}

func (s *serverSession) handleWindowChangeRequest(request *cryptossh.Request) {
	if s.pty == nil {
		_ = request.Reply(false, nil)
		return
	}
	var payload struct{ Width, Height, PixelWidth, PixelHeight uint32 }
	if cryptossh.Unmarshal(request.Payload, &payload) != nil || payload.Width < 1 || payload.Height < 1 || payload.Width > math.MaxUint16 || payload.Height > math.MaxUint16 {
		_ = request.Reply(false, nil)
		return
	}
	// A resize describes current state. Replace a stale queued size so a slow
	// backend cannot block other requests or session shutdown.
	select {
	case <-s.winch:
	default:
	}
	s.winch <- Window{Width: int(payload.Width), Height: int(payload.Height)}
	_ = request.Reply(true, nil)
}

func (s *serverSession) handleAgentForwardRequest(request *cryptossh.Request) {
	if len(request.Payload) != 0 {
		_ = request.Reply(false, nil)
		return
	}
	s.startBuiltinRequest(request, []string{helper.CommandAgent}, agentReverse, agentEnvironment)
}

func (s *serverSession) handleX11ForwardRequest(request *cryptossh.Request) {
	s.startBuiltinRequest(request, []string{helper.CommandX11}, x11Reverse, x11Environment)
}

func (s *serverSession) handleExtensionRequest(request *cryptossh.Request) {
	p := s.protocol
	if p.extensionOptions.Disabled {
		_ = request.Reply(false, nil)
		return
	}
	s.startExternalRequest(request, extension.KindRequests, request.Type,
		externalReverse, p.readExtensionEnvironment)
}

// startRequestListener authorizes one request listener, answers the SSH request with
// its startup payload, and records the listener for release.
func (s *serverSession) startRequestListener(request *cryptossh.Request, route channelRoute, open func() ([]byte, *reverseListener, error)) {
	if s.started || s.hasListener(request.Type) {
		_ = request.Reply(false, nil)
		return
	}
	operation := sshprotocol.Operation{ChannelType: sshprotocol.ChannelSession, RequestType: request.Type}
	finish, err := s.protocol.beginOperation(operation)
	if err != nil {
		slog.WarnContext(s.ctx, "container request failed", "request_type", request.Type, "err", err)
		_ = request.Reply(false, nil)
		return
	}
	reply, listener, err := open()
	if err != nil {
		finish(0, err)
		slog.WarnContext(s.ctx, "container request failed", "request_type", request.Type, "err", err)
		_ = request.Reply(false, nil)
		return
	}
	if listener != nil {
		s.listeners = append(s.listeners, sessionListener{requestType: request.Type, listener: listener})
		go listener.serve(s.conn, route)
	}
	finish(0, nil)
	_ = request.Reply(true, reply)
}

func (s *serverSession) startBuiltinRequest(request *cryptossh.Request, command []string, route channelRoute, decode func([]byte) ([]byte, map[string]string, error)) {
	s.startRequestListener(request, route, func() ([]byte, *reverseListener, error) {
		listener, payload, err := s.protocol.openListener(command, request.Payload)
		if err != nil {
			return nil, nil, err
		}
		reply, env, err := decode(payload)
		if err != nil {
			listener.abort()
			return nil, nil, err
		}
		s.setExtensionEnv(env)
		return reply, listener, nil
	})
}

func (s *serverSession) startExternalRequest(request *cryptossh.Request, kind, name string, route channelRoute, decode func([]byte) ([]byte, map[string]string, error)) {
	s.startRequestListener(request, route, func() ([]byte, *reverseListener, error) {
		session, payload, err := s.protocol.openExtension(externalEntry{kind: kind, name: name}, request.Payload)
		if err != nil {
			return nil, nil, err
		}
		reply, env, err := decode(payload)
		if err != nil {
			session.abort()
			return nil, nil, err
		}
		s.setExtensionEnv(env)
		if session.helper == nil {
			_ = session.process.Close()
			return reply, nil, nil
		}
		return reply, &reverseListener{protocol: s.protocol, helper: session.helper}, nil
	})
}

// hasListener reports whether the session already started a listener for the
// request type.
func (s *serverSession) hasListener(requestType string) bool {
	return slices.ContainsFunc(s.listeners, func(started sessionListener) bool {
		return started.requestType == requestType
	})
}

// exit reports the operation status and ends the session. release closes the
// channel after the operation task returns.
func (s *serverSession) exit(code int) error {
	_, err := s.SendRequest(sshprotocol.RequestExitStatus, false, cryptossh.Marshal(struct{ Status uint32 }{uint32(code)}))
	s.cancel()
	return err
}

func (s *serverSession) command() []string {
	command, _ := shlex.Split(s.rawCmd, true)
	return command
}

func (s *serverSession) writeError(terminal bool, err error) {
	if terminal {
		_, _ = fmt.Fprintln(s, err)
		return
	}
	_, _ = fmt.Fprintln(s.Stderr(), err)
}

func (s *serverSession) setExtensionEnv(env map[string]string) {
	if s.extensionEnv == nil {
		s.extensionEnv = env
		return
	}
	maps.Copy(s.extensionEnv, env)
}

func agentEnvironment(payload []byte) ([]byte, map[string]string, error) {
	env := map[string]string{sshprotocol.EnvironmentSSHAuthSock: string(payload)}
	if err := extension.ValidateEnvOverrides(env, []string{sshprotocol.EnvironmentSSHAuthSock}, true); err != nil {
		return nil, nil, err
	}
	return nil, env, nil
}

func x11Environment(payload []byte) ([]byte, map[string]string, error) {
	var reply struct {
		Display    string
		Xauthority string
	}
	if err := cryptossh.Unmarshal(payload, &reply); err != nil {
		return nil, nil, err
	}
	env := map[string]string{
		sshprotocol.EnvironmentDisplay:    reply.Display,
		sshprotocol.EnvironmentXAuthority: reply.Xauthority,
	}
	if err := extension.ValidateEnvOverrides(env, []string{sshprotocol.EnvironmentDisplay, sshprotocol.EnvironmentXAuthority}, false); err != nil {
		return nil, nil, err
	}
	return nil, env, nil
}
