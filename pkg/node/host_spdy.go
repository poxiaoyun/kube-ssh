package node

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"sync"
	"time"

	remotecommandconsts "k8s.io/apimachinery/pkg/util/remotecommand"
	"k8s.io/cri-streaming/pkg/streaming/portforward"
	"k8s.io/cri-streaming/pkg/streaming/remotecommand"
	utilexec "k8s.io/utils/exec"
)

const (
	spdyStreamCreationTimeout = 30 * time.Second
	spdyIdleTimeout           = 4 * time.Hour
	hostDialTimeout           = 10 * time.Second
)

type execStreamSpec struct {
	Stdin  bool
	Stdout bool
	Stderr bool
	TTY    bool
}

func serveSPDYExec(w http.ResponseWriter, r *http.Request, spec execStreamSpec, run func(context.Context, RunOptions) (int, error)) {
	opts := &remotecommand.Options{
		Stdin:  spec.Stdin,
		Stdout: spec.Stdout,
		Stderr: spec.Stderr && !spec.TTY,
		TTY:    spec.TTY,
	}
	remotecommand.ServeExec(
		w, r,
		hostExecAdapter{run: run},
		"", "", "", nil,
		opts,
		spdyIdleTimeout, spdyStreamCreationTimeout,
		remotecommandconsts.SupportedStreamingProtocols,
	)
}

type hostExecAdapter struct {
	run func(context.Context, RunOptions) (int, error)
}

func (a hostExecAdapter) ExecInContainer(ctx context.Context, _, _, _ string, _ []string, in io.Reader, out, errOut io.WriteCloser, tty bool, resize <-chan remotecommand.TerminalSize, _ time.Duration) error {
	var resizeCh chan ResizeEvent
	if resize != nil {
		resizeCh = make(chan ResizeEvent, 4)
		go func() {
			defer close(resizeCh)
			for ev := range resize {
				select {
				case resizeCh <- ResizeEvent{Width: ev.Width, Height: ev.Height}:
				case <-ctx.Done():
					return
				}
			}
		}()
	}
	code, err := a.run(ctx, RunOptions{
		Stdin:  in,
		Stdout: out,
		Stderr: errOut,
		TTY:    tty,
		Resize: resizeCh,
	})
	if err != nil {
		return err
	}
	if code != 0 {
		return utilexec.CodeExitError{
			Err:  fmt.Errorf("command terminated with exit code %d", code),
			Code: code,
		}
	}
	return nil
}

func serveSPDYPortForward(w http.ResponseWriter, r *http.Request, allowedPort uint32) {
	opts := &portforward.V4Options{Ports: []int32{int32(allowedPort)}}
	portforward.ServePortForward(
		w, r,
		hostPortForwarder{allowedPort: allowedPort},
		"", "", opts,
		spdyIdleTimeout, spdyStreamCreationTimeout,
		portforward.SupportedProtocols,
	)
}

type hostPortForwarder struct {
	allowedPort uint32
}

func (f hostPortForwarder) PortForward(ctx context.Context, _, _ string, port int32, stream io.ReadWriteCloser) error {
	if uint32(port) != f.allowedPort {
		return fmt.Errorf("port %d is not allowed", port)
	}
	dialer := &net.Dialer{Timeout: hostDialTimeout}
	localConn, err := dialer.DialContext(ctx, "tcp", net.JoinHostPort("localhost", strconv.Itoa(int(port))))
	if err != nil {
		return fmt.Errorf("dial host port %d: %w", port, err)
	}
	defer localConn.Close()

	stopClose := context.AfterFunc(ctx, func() {
		_ = localConn.Close()
		_ = stream.Close()
	})
	defer stopClose()

	var wg sync.WaitGroup
	wg.Go(func() {
		_, _ = io.Copy(localConn, stream)
		if tcpConn, ok := localConn.(*net.TCPConn); ok {
			_ = tcpConn.CloseWrite()
		}
	})
	_, copyErr := io.Copy(stream, localConn)
	_ = stream.Close()
	wg.Wait()
	return copyErr
}
