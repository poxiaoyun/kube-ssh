package node

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"syscall"
	"time"

	"github.com/creack/pty"
)

const (
	// DefaultHostGracePeriod is the interval between SIGTERM and SIGKILL when
	// terminating a cancelled host process group.
	DefaultHostGracePeriod = 5 * time.Second

	defaultHostPath = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
)

// ResizeEvent is one PTY window resize event delivered over the SPDY resize
// stream.
type ResizeEvent struct {
	// Width is the terminal width in columns.
	Width uint16 `json:"Width"`
	// Height is the terminal height in rows.
	Height uint16 `json:"Height"`
}

// RunOptions describes one host-namespace command execution.
type RunOptions struct {
	// Command is the full argv executed in the host namespaces.
	Command []string
	// Stdin supplies process input when non-nil.
	Stdin io.Reader
	// Stdout receives process output when non-nil.
	Stdout io.Writer
	// Stderr receives process stderr when TTY is false and Stderr is non-nil.
	Stderr io.Writer
	// TTY allocates a PTY for the child process when true.
	TTY bool
	// Resize delivers PTY window resize events while TTY is true.
	Resize <-chan ResizeEvent
}

// HostRunner executes a command in the target Node's host namespaces.
type HostRunner interface {
	// Check verifies that host execution prerequisites are available.
	Check(ctx context.Context) error
	// Run starts opts.Command in the host namespaces and returns its exit code.
	Run(ctx context.Context, opts RunOptions) (int, error)
}

// NSenterRunner executes host commands via util-linux nsenter against PID 1.
//
// Because kube-ssh-node runs with hostPID: true and hostNetwork: true, entering
// only the mount, UTS, and IPC namespaces (-m -u -i) without -p --fork keeps
// the child process directly under kube-ssh-node in its own process group so
// cancellation reliably terminates the entire process group.
type NSenterRunner struct {
	// NSenterPath is the path or name of the util-linux nsenter binary.
	NSenterPath string
	// GracePeriod is the interval between SIGTERM and SIGKILL on cancellation.
	GracePeriod time.Duration
}

// NewNSenterRunner constructs a HostRunner backed by nsenter.
func NewNSenterRunner(gracePeriod time.Duration) *NSenterRunner {
	if gracePeriod <= 0 {
		gracePeriod = DefaultHostGracePeriod
	}
	return &NSenterRunner{
		NSenterPath: "nsenter",
		GracePeriod: gracePeriod,
	}
}

// Check verifies that the nsenter binary and /proc/1/ns/mnt are accessible.
func (r *NSenterRunner) Check(_ context.Context) error {
	bin := r.NSenterPath
	if bin == "" {
		bin = "nsenter"
	}
	if _, err := exec.LookPath(bin); err != nil {
		return fmt.Errorf("nsenter binary unavailable: %w", err)
	}
	if _, err := os.Stat("/proc/1/ns/mnt"); err != nil {
		return fmt.Errorf("host mount namespace /proc/1/ns/mnt unavailable: %w", err)
	}
	return nil
}

// Run executes opts.Command inside host mount, UTS, and IPC namespaces with a
// clean minimal host environment.
func (r *NSenterRunner) Run(ctx context.Context, opts RunOptions) (int, error) {
	if len(opts.Command) == 0 {
		return 1, fmt.Errorf("command is required")
	}
	bin := r.NSenterPath
	if bin == "" {
		bin = "nsenter"
	}
	args := make([]string, 0, len(opts.Command)+7)
	args = append(args, "-t", "1", "-m", "-u", "-i", "--wdns=/root", "--")
	args = append(args, opts.Command...)

	cmd := exec.Command(bin, args...) // #nosec G204 -- arguments are passed directly without shell interpolation
	cmd.Env = cleanHostEnv()

	if opts.TTY {
		return r.runPTY(ctx, cmd, opts)
	}
	return r.runPipes(ctx, cmd, opts)
}

func (r *NSenterRunner) runPipes(ctx context.Context, cmd *exec.Cmd, opts RunOptions) (int, error) {
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	// Copy opts.Stdin through StdinPipe instead of assigning cmd.Stdin directly.
	// Assigning a non-*os.File io.Reader to cmd.Stdin makes cmd.Wait block until
	// the reader returns EOF, which deadlocks non-interactive SSH exec sessions
	// whose client keeps stdin open until it receives exit-status.
	var stdinPipe io.WriteCloser
	if opts.Stdin != nil {
		var err error
		stdinPipe, err = cmd.StdinPipe()
		if err != nil {
			return 1, fmt.Errorf("create host stdin pipe: %w", err)
		}
	}
	cmd.Stdout = opts.Stdout
	cmd.Stderr = opts.Stderr

	if err := cmd.Start(); err != nil {
		if stdinPipe != nil {
			_ = stdinPipe.Close()
		}
		return 1, fmt.Errorf("start host process: %w", err)
	}
	if stdinPipe != nil {
		go func() {
			defer stdinPipe.Close()
			_, _ = io.Copy(stdinPipe, opts.Stdin)
		}()
	}
	return r.waitWithCancel(ctx, cmd)
}

func (r *NSenterRunner) runPTY(ctx context.Context, cmd *exec.Cmd, opts RunOptions) (int, error) {
	ptmx, err := pty.Start(cmd)
	if err != nil {
		return 1, fmt.Errorf("start host PTY process: %w", err)
	}
	defer ptmx.Close()

	if opts.Resize != nil {
		go func() {
			for event := range opts.Resize {
				if event.Width == 0 || event.Height == 0 {
					continue
				}
				_ = pty.Setsize(ptmx, &pty.Winsize{Cols: event.Width, Rows: event.Height})
			}
		}()
	}

	if opts.Stdin != nil {
		go func() {
			_, _ = io.Copy(ptmx, opts.Stdin)
		}()
	}

	stdoutDone := make(chan struct{})
	go func() {
		defer close(stdoutDone)
		if opts.Stdout != nil {
			_, _ = io.Copy(opts.Stdout, ptmx)
		}
	}()

	code, err := r.waitWithCancel(ctx, cmd)
	_ = ptmx.Close()
	<-stdoutDone
	return code, err
}

func (r *NSenterRunner) waitWithCancel(ctx context.Context, cmd *exec.Cmd) (int, error) {
	waitDone := make(chan error, 1)
	go func() {
		waitDone <- cmd.Wait()
	}()

	select {
	case err := <-waitDone:
		return exitStatus(err)
	case <-ctx.Done():
		pgid := cmd.Process.Pid
		_ = syscall.Kill(-pgid, syscall.SIGTERM)
		grace := r.GracePeriod
		if grace <= 0 {
			grace = DefaultHostGracePeriod
		}
		timer := time.NewTimer(grace)
		defer timer.Stop()
		select {
		case err := <-waitDone:
			return exitStatus(err)
		case <-timer.C:
			_ = syscall.Kill(-pgid, syscall.SIGKILL)
			err := <-waitDone
			return exitStatus(err)
		}
	}
}

func exitStatus(err error) (int, error) {
	if err == nil {
		return 0, nil
	}
	if exitErr, ok := errors.AsType[*exec.ExitError](err); ok {
		return exitErr.ExitCode(), nil
	}
	return 1, err
}

func cleanHostEnv() []string {
	return []string{
		"PATH=" + defaultHostPath,
		"HOME=/root",
		"USER=root",
		"LOGNAME=root",
	}
}
