package podssh

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"path"
	"strings"
	"time"

	cryptossh "golang.org/x/crypto/ssh"
	protocol "xiaoshiai.cn/kube-ssh/extension-protocol"
	"xiaoshiai.cn/kube-ssh/pkg/extension"
	"xiaoshiai.cn/kube-ssh/pkg/ioproxy"
	"xiaoshiai.cn/kube-ssh/pkg/metrics"
	"xiaoshiai.cn/kube-ssh/pkg/podssh/backend"
	"xiaoshiai.cn/kube-ssh/pkg/sshprotocol"
)

func (s *Protocol) handleSession(sess sshprotocol.ServerSession) int {
	if sess.RequestType() == sshprotocol.RequestExec && isSCPCommand(sess.Command()) {
		return s.handleSCP(sess)
	}
	operation, request := s.resolveSession(sess)
	return s.runSessionOperation(sess, operation, request.TTY, func(ctx context.Context) (int, error) {
		return s.backend.Exec(ctx, request)
	})
}

func (s *Protocol) handleSCP(sess sshprotocol.ServerSession) int {
	session, ok := sess.(*serverSession)
	if !ok {
		return 1
	}
	operation := sessionOperation(sshprotocol.RequestExec, sess.RawCommand())
	return s.runSessionOperation(sess, operation, false, func(ctx context.Context) (int, error) {
		remote, err := s.openBuiltinStream(ctx, session.conn, protocol.ChannelOpenRequest{
			ChannelType: extension.BuiltinSCP,
			SessionID:   session.id,
			Data:        extension.EncodeCommand(sess.Command()[1:]),
		})
		if err != nil {
			return 1, err
		}
		defer remote.Close()
		proxyErr := s.proxySCP(ctx, session.Channel, remote)
		exitCode := 0
		if proxyErr != nil {
			exitCode = 1
		}
		select {
		case code, ok := <-remote.Exit:
			if ok {
				exitCode = code
			}
		case <-time.After(2 * time.Second):
		case <-ctx.Done():
		}
		return exitCode, proxyErr
	})
}

func (s *Protocol) resolveSession(sess sshprotocol.ServerSession) (sshprotocol.Operation, backend.ExecRequest) {
	rawCmd := sess.RawCommand()
	requestType := sess.RequestType()
	operation := sessionOperation(requestType, rawCmd)

	ptyInfo, winCh, isPty := sess.Pty()
	env := s.filterEnv(sess.Environ())
	if session, ok := sess.(sessionExtensionEnvironment); ok {
		env = appendExtensionEnvironment(env, session.ExtensionEnvironment())
	}
	if isPty && ptyInfo.Term != "" {
		env = append(env, "TERM="+ptyInfo.Term)
	}

	command := buildCommand(requestType == sshprotocol.RequestExec, rawCmd, env, s.defaultShell)

	req := backend.ExecRequest{
		Target:  s.target,
		Command: command,
		Stdin:   sess,
		Stdout:  sess,
		TTY:     isPty,
	}
	if isPty {
		req.TerminalSizeQueue = &windowSizeQueue{
			initW: uint16(ptyInfo.Window.Width),
			initH: uint16(ptyInfo.Window.Height),
			ch:    winCh,
		}
	} else {
		req.Stderr = sess.Stderr()
	}

	return operation, req
}

func sessionOperation(requestType, command string) sshprotocol.Operation {
	return sshprotocol.Operation{ChannelType: sshprotocol.ChannelSession, RequestType: requestType, Command: command}
}

func isSCPCommand(argv []string) bool {
	if len(argv) == 0 || path.Base(argv[0]) != "scp" {
		return false
	}
	for _, arg := range argv[1:] {
		if arg == "-t" || arg == "-f" || strings.HasPrefix(arg, "-t") || strings.HasPrefix(arg, "-f") {
			return true
		}
	}
	return false
}

func writeSessionError(sess sshprotocol.ServerSession, isPty bool, err error) {
	if isPty {
		_, _ = fmt.Fprintln(sess, err)
		return
	}
	_, _ = fmt.Fprintln(sess.Stderr(), err)
}

// buildCommand returns the argv to pass to the backend, prepending env(1) pairs
// when env is non-empty.
//
//   - shell request: ["/bin/sh"] or ["env", "K=V", "/bin/sh"]
//   - exec  request: ["/bin/sh", "-c", rawCmd] or ["env", "K=V", "/bin/sh", "-c", rawCmd]
func buildCommand(isExec bool, rawCmd string, env []string, defaultShell string) []string {
	var argv []string
	if len(env) > 0 {
		argv = append([]string{"env"}, env...)
	}
	if isExec {
		return append(argv, defaultShell, "-c", rawCmd)
	}
	return append(argv, defaultShell)
}

func appendEnvOverride(env []string, key, value string) []string {
	prefix := key + "="
	result := make([]string, 0, len(env)+1)
	for _, item := range env {
		if strings.HasPrefix(item, prefix) {
			continue
		}
		result = append(result, item)
	}
	return append(result, prefix+value)
}

// appendExtensionEnvironment applies extension-provided overrides after the
// client environment filter so an extension wins for the variables it owns.
func appendExtensionEnvironment(env, overrides []string) []string {
	for _, override := range overrides {
		key, value, ok := strings.Cut(override, "=")
		if !ok {
			continue
		}
		env = appendEnvOverride(env, key, value)
	}
	return env
}

// sessionExtensionEnvironment is implemented by sessions that received
// extension environment overrides.
type sessionExtensionEnvironment interface {
	ExtensionEnvironment() []string
}

// windowSizeQueue adapts SSH window events to backend.TerminalSizeQueue.
// It sends the initial PTY size on the first Next() call, then blocks on the
// channel for subsequent resize events.
type windowSizeQueue struct {
	initialSent bool
	initW       uint16
	initH       uint16
	ch          <-chan sshprotocol.Window
}

func (q *windowSizeQueue) Next() *backend.TerminalSize {
	if !q.initialSent {
		q.initialSent = true
		return &backend.TerminalSize{Width: q.initW, Height: q.initH}
	}
	w, ok := <-q.ch
	if !ok {
		return nil
	}
	return &backend.TerminalSize{Width: uint16(w.Width), Height: uint16(w.Height)}
}

func (p *Protocol) filterEnv(envs []string) []string {
	var result []string
	for _, env := range envs {
		key, _, found := strings.Cut(env, "=")
		if found && !strings.EqualFold(key, sshprotocol.EnvironmentSSHAuthSock) && p.envAllowed(key) {
			result = append(result, env)
		}
	}
	return result
}

func (s *Protocol) handleSFTP(sess sshprotocol.ServerSession) int {
	session, ok := sess.(*serverSession)
	if !ok {
		return 1
	}
	operation := sshprotocol.Operation{ChannelType: sshprotocol.ChannelSession, RequestType: sshprotocol.RequestSubsystem, Subsystem: sshprotocol.SubsystemSFTP}
	return s.runSessionOperation(sess, operation, false, func(ctx context.Context) (int, error) {
		remote, err := s.openBuiltinStream(ctx, session.conn, protocol.ChannelOpenRequest{
			ChannelType: extension.BuiltinSFTP,
			SessionID:   session.id,
		})
		if err != nil {
			return 1, err
		}
		defer remote.Close()
		if err := ioproxy.ProxyWithObserver(
			ctx,
			drainChannel{Channel: session.Channel},
			remote,
			s.metrics,
			metrics.StreamKindSSHExtension,
			metrics.StreamDirectionClientToBackend,
			metrics.StreamDirectionBackendToClient,
		); err != nil {
			return 1, err
		}
		return 0, nil
	})
}

func (s *Protocol) openBuiltinStream(ctx context.Context, conn cryptossh.Conn, request protocol.ChannelOpenRequest) (*protocol.Channel, error) {
	client, err := s.extensions.builtinClient(ctx, conn)
	if err != nil {
		return nil, err
	}
	return client.OpenChannel(ctx, request)
}

// drainChannel lets a built-in stream proxy finish without closing the SSH
// channel. The session owner sends exit-status and closes the channel.
type drainChannel struct {
	cryptossh.Channel
}

func (drainChannel) Close() error      { return nil }
func (drainChannel) CloseWrite() error { return nil }

// proxySCP copies one SCP session stream until the extension finishes. The
// client may keep stdin open while waiting for exit-status, so the proxy must
// not wait for the client-to-extension direction to end.
func (s *Protocol) proxySCP(ctx context.Context, channel cryptossh.Channel, remote *protocol.Channel) error {
	s.metrics.StreamOpened(metrics.StreamKindSSHExtension)
	defer s.metrics.StreamClosed(metrics.StreamKindSSHExtension)

	extensionDone := make(chan error, 1)
	go func() {
		n, err := io.Copy(channel, remote)
		s.metrics.StreamBytes(metrics.StreamKindSSHExtension, metrics.StreamDirectionBackendToClient, n)
		extensionDone <- err
	}()
	go func() {
		n, err := io.Copy(remote, channel)
		s.metrics.StreamBytes(metrics.StreamKindSSHExtension, metrics.StreamDirectionClientToBackend, n)
		_ = remote.CloseWrite()
		_ = err
	}()

	select {
	case err := <-extensionDone:
		_ = remote.Close()
		if err != nil && !errors.Is(err, io.EOF) && !errors.Is(err, net.ErrClosed) {
			return err
		}
		return nil
	case <-ctx.Done():
		_ = remote.Close()
		return nil
	}
}
