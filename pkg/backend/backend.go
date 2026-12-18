// Package backend defines Pod SSH operations against resolved Pod targets.
package backend

import (
	"context"
	"io"

	"xiaoshiai.cn/kube-ssh/pkg/ioproxy"
	"xiaoshiai.cn/kube-ssh/pkg/target"
)

// TerminalSize is the PTY window size.
type TerminalSize struct {
	Width  uint16
	Height uint16
}

// TerminalSizeQueue delivers the initial window size and subsequent resize events.
type TerminalSizeQueue interface {
	// Next blocks until the next terminal size or queue closure.
	Next() *TerminalSize
}

// ExecRequest describes a command execution against a target container.
type ExecRequest struct {
	Target *target.Target

	// Command is the full argv, including any env-injection prefix built by the caller.
	// For interactive shells: ["/bin/sh"] or ["env", "TERM=xterm", "/bin/sh"].
	// For user commands:      ["sh", "-c", rawCmd] or ["env", "K=V", "sh", "-c", rawCmd].
	Command []string

	Stdin  io.Reader
	Stdout io.Writer
	// Stderr is only used when TTY is false. PTY backends normally merge it into stdout.
	Stderr io.Writer

	TTY bool

	// TerminalSizeQueue delivers the initial window size and subsequent resize events.
	// Required when TTY is true; nil otherwise.
	TerminalSizeQueue TerminalSizeQueue
}

// PortForwardRequest identifies one port in a target Pod network namespace.
type PortForwardRequest struct {
	Target *target.Target
	Port   uint32
}

// StreamRequest binds a file-transfer or helper session to its target and I/O.
type StreamRequest struct {
	Target *target.Target
	Stdin  io.Reader
	Stdout io.Writer
	Stderr io.Writer
}

// HelperExecRequest describes one helper command. The transport owns preparing
// and locating a compatible helper before running Command.
type HelperExecRequest struct {
	StreamRequest
	Capability string
	Command    []string
}

// Backend executes operations against already-resolved targets.
type Backend interface {
	// Exec runs one command or shell in the target container.
	Exec(ctx context.Context, req ExecRequest) (int, error)
	// PortForward opens a direct-tcpip stream from the target network context.
	PortForward(ctx context.Context, req PortForwardRequest) (ioproxy.HalfCloser, error)
	// ExecHelper runs one compatible helper command with the supplied stdio.
	// A process exit returns its status; transport failures return an error.
	ExecHelper(ctx context.Context, req HelperExecRequest) (int, error)
}
