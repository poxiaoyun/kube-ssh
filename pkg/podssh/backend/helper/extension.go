package helper

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os/exec"
	"syscall"
	"time"

	"xiaoshiai.cn/kube-ssh/pkg/extension"
)

// RunExecExtension resolves one container extension entry and hosts its process
// for one SSH connection. The extension owns the stdin/stdout byte stream; this
// helper only enforces the extension root boundary and process-group
// lifetime.
func RunExecExtension(ctx context.Context, args []string, stdin io.Reader, stdout, stderr io.Writer) error {
	flags := flag.NewFlagSet("exec-extension", flag.ContinueOnError)
	flags.SetOutput(stderr)
	kind := flags.String("kind", "", "extension entry kind: builtins, requests, subsystems, or channels")
	name := flags.String("name", "", "extension entry name")
	grace := flags.Duration("grace-period", 5*time.Second, "time between SIGTERM and SIGKILL for the extension process group")
	var extensionRoots []string
	flags.Func("extension-root", "extension root directory; repeatable", func(value string) error {
		extensionRoots = append(extensionRoots, value)
		return nil
	})
	if err := flags.Parse(args); err != nil {
		return err
	}
	if *grace <= 0 {
		return fmt.Errorf("grace period must be positive")
	}
	if *kind == extension.BuiltinKind {
		if *name != extension.BuiltinCore {
			return fmt.Errorf("unsupported built-in extension %q", *name)
		}
		stdinReadCloser, ok := stdin.(io.ReadCloser)
		if !ok {
			return fmt.Errorf("built-in extension requires a closable stdin")
		}
		stdoutWriteCloser, ok := stdout.(io.WriteCloser)
		if !ok {
			return fmt.Errorf("built-in extension requires a closable stdout")
		}
		return ServeBuiltin(ctx, stdinReadCloser, stdoutWriteCloser)
	}

	path, err := extension.Resolve(extensionRoots, *kind, *name)
	if err != nil {
		return err
	}

	childStdin, childStdinWriter := io.Pipe()
	cmd := exec.Command(path)
	cmd.Stdin = childStdin
	cmd.Stdout = stdout
	cmd.Stderr = stderr
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true, Pdeathsig: syscall.SIGKILL}
	if err := cmd.Start(); err != nil {
		_ = childStdin.Close()
		_ = childStdinWriter.Close()
		return fmt.Errorf("start extension %s/%s: %w", *kind, *name, err)
	}

	stdinClosed := make(chan struct{})
	go func() {
		_, _ = io.Copy(childStdinWriter, stdin)
		_ = childStdinWriter.Close()
		close(stdinClosed)
	}()
	waited := make(chan error, 1)
	go func() { waited <- cmd.Wait() }()

	var waitErr error
	select {
	case waitErr = <-waited:
	case <-stdinClosed:
		waitErr = terminateExtensionGroup(cmd.Process.Pid, waited, *grace)
	case <-ctx.Done():
		waitErr = terminateExtensionGroup(cmd.Process.Pid, waited, *grace)
	}
	_ = childStdin.Close()
	_ = childStdinWriter.Close()

	if waitErr == nil {
		return nil
	}
	var exitErr *exec.ExitError
	if errors.As(waitErr, &exitErr) {
		return fmt.Errorf("extension %s/%s exited: %w", *kind, *name, waitErr)
	}
	return fmt.Errorf("run extension %s/%s: %w", *kind, *name, waitErr)
}

// terminateExtensionGroup asks the extension's process group to stop and
// escalates to SIGKILL after grace. Negating the process id targets every
// process that stayed in the group inherited from the extension main process.
func terminateExtensionGroup(pgid int, waited <-chan error, grace time.Duration) error {
	select {
	case err := <-waited:
		return err
	default:
	}
	_ = syscall.Kill(-pgid, syscall.SIGTERM)
	timer := time.NewTimer(grace)
	defer timer.Stop()
	select {
	case err := <-waited:
		return err
	case <-timer.C:
		_ = syscall.Kill(-pgid, syscall.SIGKILL)
		return <-waited
	}
}
