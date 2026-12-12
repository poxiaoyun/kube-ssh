package podssh

import (
	"fmt"
	"maps"
	"slices"
	"strings"

	"xiaoshiai.cn/kube-ssh/pkg/podssh/backend"
	"xiaoshiai.cn/kube-ssh/pkg/podssh/backend/helper"
	"xiaoshiai.cn/kube-ssh/pkg/sshprotocol"
)

// Window is an SSH terminal's character-cell dimensions.
type Window struct {
	Width, Height int
}

// PTY describes the terminal requested by an SSH client.
type PTY struct {
	Term   string
	Window Window
}

// handleSession runs the accepted session operation and returns its exit code.
func (p *Protocol) handleSession(s *serverSession) int {
	operation := sshprotocol.Operation{ChannelType: sshprotocol.ChannelSession, RequestType: s.requestType, Command: s.rawCmd}
	if s.requestType == sshprotocol.RequestSubsystem {
		operation.Subsystem = s.subsystem
	}
	code := 1
	finish, err := p.beginOperation(operation)
	if err != nil {
		s.writeError(s.pty != nil, err)
		return code
	}
	var runErr error
	code, runErr = p.runSession(s, operation)
	if runErr != nil {
		s.writeError(s.pty != nil, runErr)
		if code == 0 {
			code = 1
		}
	}
	finish(code, runErr)
	return code
}

// runSession starts the operation selected for the session request.
func (p *Protocol) runSession(s *serverSession, operation sshprotocol.Operation) (int, error) {
	switch operation.RequestType {
	case sshprotocol.RequestSubsystem:
		switch operation.Subsystem {
		case sshprotocol.SubsystemSFTP:
			return p.execHelper(s, helper.CommandSFTP, []string{helper.CommandSFTP})
		default:
			return p.runSubsystem(s, operation)
		}
	case sshprotocol.RequestExec:
		if argv := s.command(); sshprotocol.IsSCPCommand(argv) {
			return p.execHelper(s, helper.CommandSCP, append([]string{helper.CommandSCP}, argv[1:]...))
		}
		return p.backend.Exec(s.ctx, p.execRequest(s))
	case sshprotocol.RequestShell:
		return p.backend.Exec(s.ctx, p.execRequest(s))
	default:
		return 0, fmt.Errorf("unsupported session request %q", operation.RequestType)
	}
}

// execHelper runs one built-in helper command over the session's stdio.
func (p *Protocol) execHelper(s *serverSession, capability string, command []string) (int, error) {
	return p.backend.ExecHelper(s.ctx, backend.HelperExecRequest{
		StreamRequest: backend.StreamRequest{Target: p.target, Stdin: s, Stdout: s, Stderr: s.Stderr()},
		Capability:    capability,
		Command:       command,
	})
}

func (p *Protocol) execRequest(s *serverSession) backend.ExecRequest {
	terminal := s.pty != nil
	env := make([]string, 0, len(s.env)+len(s.extensionEnv)+1)
	for _, item := range s.env {
		key, _, ok := strings.Cut(item, "=")
		if ok && !strings.EqualFold(key, sshprotocol.EnvironmentSSHAuthSock) && p.envAllowed(key) {
			env = append(env, item)
		}
	}
	if len(s.extensionEnv) > 0 {
		kept := env[:0]
		for _, item := range env {
			key, _, _ := strings.Cut(item, "=")
			if _, overridden := s.extensionEnv[key]; !overridden {
				kept = append(kept, item)
			}
		}
		env = kept
		for _, key := range slices.Sorted(maps.Keys(s.extensionEnv)) {
			env = append(env, key+"="+s.extensionEnv[key])
		}
	}
	if terminal && s.pty.Term != "" {
		env = append(env, "TERM="+s.pty.Term)
	}
	command := make([]string, 0, len(env)+3)
	if len(env) > 0 {
		command = append(command, "env")
		command = append(command, env...)
	}
	if s.requestType == sshprotocol.RequestExec {
		command = append(command, p.defaultShell, "-c", s.rawCmd)
	} else {
		command = append(command, p.defaultShell)
	}
	request := backend.ExecRequest{
		Target:  p.target,
		Command: command,
		Stdin:   s,
		Stdout:  s,
		TTY:     terminal,
	}
	if terminal {
		request.TerminalSizeQueue = &windowSizeQueue{
			initW: uint16(s.pty.Window.Width),
			initH: uint16(s.pty.Window.Height),
			ch:    s.winch,
		}
		return request
	}
	request.Stderr = s.Stderr()
	return request
}

// windowSizeQueue adapts SSH window events to backend.TerminalSizeQueue.
// It sends the initial PTY size on the first Next() call, then blocks on the
// channel for subsequent resize events.
type windowSizeQueue struct {
	initialSent bool
	initW       uint16
	initH       uint16
	ch          <-chan Window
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
