package backend

import (
	"context"
	"errors"
	"fmt"
	"io"
	"strings"
	"sync"

	helperpkg "xiaoshiai.cn/kube-ssh/pkg/podssh/backend/helper"
)

type lockedBuffer struct {
	mu  sync.Mutex
	buf strings.Builder
}

func (b *lockedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *lockedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

// Extension starts one container extension entry through kube-ssh-helper and
// exposes its protocol stream. The helper owns directory resolution, process
// group lifetime, and the SIGTERM/SIGKILL cleanup.
func (e *Executor) Extension(ctx context.Context, req ExtensionRequest) (ExtensionProcess, error) {
	ctx, cancel := context.WithCancel(ctx)
	stdinReader, stdinWriter := io.Pipe()
	stdoutReader, stdoutWriter := io.Pipe()
	stderr := &lockedBuffer{}
	result := newTerminalResult()

	command := []string{helperpkg.CommandExecExtension, "--kind", req.Kind, "--name", req.Name}
	for _, root := range req.ExtensionRoots {
		command = append(command, "--extension-root", root)
	}
	if req.GracePeriod > 0 {
		command = append(command, "--grace-period", req.GracePeriod.String())
	}

	go func() {
		defer stdoutWriter.Close()
		exitCode, err := e.transport.ExecHelper(ctx, HelperExecRequest{
			StreamRequest: StreamRequest{
				Target: req.Target,
				Stdin:  stdinReader,
				Stdout: stdoutWriter,
				Stderr: stderr,
			},
			Capability: helperpkg.CapabilityExecExtension,
			Command:    command,
		})
		_ = stdinReader.Close()
		switch {
		case err != nil:
			result.complete(err)
		case exitCode != 0:
			result.complete(fmt.Errorf("extension helper exited with %d: %s", exitCode, strings.TrimSpace(stderr.String())))
		default:
			result.complete(nil)
		}
	}()

	return &extensionProcess{
		stdin:  stdinWriter,
		stdout: stdoutReader,
		stderr: stderr,
		result: result,
		cancel: cancel,
	}, nil
}

type extensionProcess struct {
	stdin  *io.PipeWriter
	stdout *io.PipeReader
	stderr *lockedBuffer
	result *terminalResult
	cancel context.CancelFunc
}

func (p *extensionProcess) Stdin() io.WriteCloser { return p.stdin }
func (p *extensionProcess) Stdout() io.ReadCloser { return p.stdout }
func (p *extensionProcess) Stderr() string        { return p.stderr.String() }
func (p *extensionProcess) Wait() error           { return p.result.wait() }
func (p *extensionProcess) Close() error {
	p.cancel()
	return errors.Join(p.stdin.Close(), p.stdout.Close())
}

var _ ExtensionProcess = (*extensionProcess)(nil)
