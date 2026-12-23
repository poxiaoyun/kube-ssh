package helper

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"sync"

	"github.com/hashicorp/yamux"
	"golang.org/x/crypto/ssh"
	protocol "xiaoshiai.cn/kube-ssh/extension-protocol"
	"xiaoshiai.cn/kube-ssh/pkg/ioproxy"
)

type openedListener struct {
	listener net.Listener
	reply    []byte
	destroy  func()
}

// RunListener serves one agent, forward, or x11 listener over conn. The first
// stream sets up the listener; its EOF stops acceptance while open streams
// drain. Closing the exec connection or cancelling ctx also stops the open
// streams.
func RunListener(ctx context.Context, command string, conn io.ReadWriteCloser) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	mux, err := yamux.Server(conn, protocol.YamuxConfig())
	if err != nil {
		return err
	}
	stopMux := context.AfterFunc(ctx, func() { _ = mux.Close() })
	defer stopMux()
	// The process exits after this function, so closing the transport ends the
	// remaining yamux goroutines without waiting for the peer.
	defer func() { _ = conn.Close() }()
	go func() {
		select {
		case <-mux.CloseChan():
			cancel()
		case <-ctx.Done():
		}
	}()

	control, err := mux.AcceptStreamWithContext(ctx)
	if err != nil {
		return err
	}
	request, err := protocol.ReadPayload(control)
	if err != nil {
		return err
	}
	opened, err := openListener(ctx, command, request)
	if err != nil {
		return errors.Join(err, protocol.WriteReply(control, nil, err))
	}
	defer opened.destroy()
	if err := protocol.WriteReply(control, opened.reply, nil); err != nil {
		return err
	}
	// The gateway half-closes the control stream to stop new connections. The
	// listener stops accepting while the connections it accepted keep draining.
	go func() {
		_, _ = io.Copy(io.Discard, control)
		opened.destroy()
	}()
	var active sync.WaitGroup
	defer active.Wait()
	for {
		accepted, err := opened.listener.Accept()
		if err != nil {
			break
		}
		raw, err := mux.OpenStream()
		if err != nil {
			_ = accepted.Close()
			break
		}
		active.Go(func() { proxyListenerConn(ctx, raw, accepted) })
	}
	opened.destroy()
	// yamux closes only its write side. Acknowledge the stop after the socket
	// is gone.
	return control.Close()
}

func openListener(ctx context.Context, command string, payload []byte) (openedListener, error) {
	var config net.ListenConfig
	switch command {
	case CommandAgent:
		if len(payload) != 0 {
			return openedListener{}, errors.New("agent request must be empty")
		}
		dir, err := os.MkdirTemp(os.Getenv("XDG_RUNTIME_DIR"), "kube-ssh-agent-")
		if err != nil {
			return openedListener{}, err
		}
		if err := os.Chmod(dir, 0o700); err != nil {
			_ = os.RemoveAll(dir)
			return openedListener{}, err
		}
		path := filepath.Join(dir, "agent.sock")
		listener, err := config.Listen(ctx, "unix", path)
		if err != nil {
			_ = os.RemoveAll(dir)
			return openedListener{}, err
		}
		return openedListener{
			listener: listener,
			reply:    []byte(path),
			destroy: sync.OnceFunc(func() {
				_ = listener.Close()
				_ = os.RemoveAll(dir)
			}),
		}, nil
	case CommandForward:
		var request struct {
			Host string
			Port uint32
		}
		if err := ssh.Unmarshal(payload, &request); err != nil {
			return openedListener{}, fmt.Errorf("decode bind address: %w", err)
		}
		if request.Port > 65535 {
			return openedListener{}, errors.New("port must be between 0 and 65535")
		}
		address := net.JoinHostPort(request.Host, strconv.FormatUint(uint64(request.Port), 10))
		listener, err := config.Listen(ctx, "tcp", address)
		if err != nil {
			return openedListener{}, err
		}
		port := uint32(listener.Addr().(*net.TCPAddr).Port)
		return openedListener{
			listener: listener,
			reply:    ssh.Marshal(struct{ Port uint32 }{Port: port}),
			destroy:  sync.OnceFunc(func() { _ = listener.Close() }),
		}, nil
	case CommandX11:
		return openX11Listener(ctx, payload)
	default:
		return openedListener{}, fmt.Errorf("unknown listener command %q", command)
	}
}

func proxyListenerConn(ctx context.Context, raw *yamux.Stream, conn net.Conn) {
	defer conn.Close()
	stream := protocol.WrapYamuxStream(raw)
	defer stream.Close()
	var origin []byte
	if addr, ok := conn.RemoteAddr().(*net.TCPAddr); ok {
		origin = ssh.Marshal(struct {
			Host string
			Port uint32
		}{Host: addr.AddrPort().Addr().Unmap().String(), Port: uint32(addr.Port)})
	}
	if err := protocol.WritePayload(stream, origin); err != nil {
		return
	}
	if _, err := protocol.ReadReply(stream); err != nil {
		return
	}
	_ = ioproxy.Proxy(ctx, conn.(ioproxy.HalfCloser), stream)
}
