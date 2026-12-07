package spdy_test

import (
	"context"
	"errors"
	"io"
	"net"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"xiaoshiai.cn/kube-ssh/pkg/spdyrpc"
	"xiaoshiai.cn/kube-ssh/pkg/x11"
	x11spdy "xiaoshiai.cn/kube-ssh/pkg/x11/spdy"
)

func TestX11ForwardStreamLifecycle(t *testing.T) {
	ctx := t.Context()
	client, _, done := startClient(t)

	forward, err := client.Listen(ctx, x11.Request{
		Protocol: "MIT-MAGIC-COOKIE-1",
		Cookie:   []byte{1, 2, 3, 4},
		Screen:   0,
	})
	if err != nil {
		t.Fatalf("Listen() error = %v", err)
	}
	if forward.XauthorityPath() == "" {
		t.Fatal("XauthorityPath() is empty")
	}
	if info, err := os.Stat(forward.XauthorityPath()); err != nil {
		t.Fatalf("Stat(XauthorityPath) error = %v", err)
	} else if info.Mode().Perm() != 0o600 {
		t.Fatalf("Xauthority mode = %o, want 600", info.Mode().Perm())
	}

	address := x11Address(t, forward.Display())
	conn, err := net.DialTimeout("tcp", address, time.Second)
	if err != nil {
		t.Fatalf("Dial() error = %v", err)
	}
	defer conn.Close()

	stream, origin, err := forward.Accept(ctx)
	if err != nil {
		t.Fatalf("Accept() error = %v", err)
	}
	defer stream.Close()
	if origin.Host != "127.0.0.1" || origin.Port == 0 {
		t.Fatalf("origin = %+v", origin)
	}
	if local, ok := conn.LocalAddr().(*net.TCPAddr); ok && int(origin.Port) != local.Port {
		t.Fatalf("origin port = %d, local port = %d", origin.Port, local.Port)
	}

	if _, err := conn.Write([]byte("hello")); err != nil {
		t.Fatalf("conn Write() error = %v", err)
	}
	if got := readExactly(t, stream, len("hello")); got != "hello" {
		t.Fatalf("stream read = %q", got)
	}
	if _, err := stream.Write([]byte("world")); err != nil {
		t.Fatalf("stream Write() error = %v", err)
	}
	if got := readExactly(t, conn, len("world")); got != "world" {
		t.Fatalf("conn read = %q", got)
	}

	if err := forward.StopAccepting(); err != nil {
		t.Fatalf("StopAccepting() error = %v", err)
	}
	if _, err := conn.Write([]byte("after-stop")); err != nil {
		t.Fatalf("active conn Write() error = %v", err)
	}
	if got := readExactly(t, stream, len("after-stop")); got != "after-stop" {
		t.Fatalf("active stream read = %q", got)
	}
	if second, err := net.DialTimeout("tcp", address, 100*time.Millisecond); err == nil {
		_ = second.Close()
		t.Fatal("second dial succeeded after StopAccepting")
	}

	if err := stream.CloseWrite(); err != nil {
		t.Fatalf("CloseWrite() error = %v", err)
	}
	buf := make([]byte, 1)
	if _, err := conn.Read(buf); err != io.EOF {
		t.Fatalf("conn Read() error = %v, want EOF after CloseWrite", err)
	}
	if _, err := conn.Write([]byte("after-fin")); err != nil {
		t.Fatalf("conn Write() after CloseWrite error = %v", err)
	}
	if got := readExactly(t, stream, len("after-fin")); got != "after-fin" {
		t.Fatalf("stream read after CloseWrite = %q", got)
	}

	if err := forward.Close(); err != nil {
		t.Fatalf("Close() error = %v", err)
	}
	if _, err := stream.Read(buf); err == nil {
		t.Fatal("stream remained readable after Close")
	}

	select {
	case err := <-done:
		t.Fatalf("Serve() stopped while connection remained open: %v", err)
	default:
	}
}

func TestX11ForwardSingleConnection(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	client, _, _ := startClient(t)

	forward, err := client.Listen(ctx, x11.Request{
		Protocol:         "MIT-MAGIC-COOKIE-1",
		Cookie:           []byte{1},
		SingleConnection: true,
	})
	if err != nil {
		t.Fatalf("Listen() error = %v", err)
	}
	defer forward.Close()

	address := x11Address(t, forward.Display())
	conn, err := net.DialTimeout("tcp", address, time.Second)
	if err != nil {
		t.Fatalf("Dial() error = %v", err)
	}
	defer conn.Close()
	stream, _, err := forward.Accept(ctx)
	if err != nil {
		t.Fatalf("Accept() error = %v", err)
	}
	defer stream.Close()

	if second, err := net.DialTimeout("tcp", address, 100*time.Millisecond); err == nil {
		_ = second.Close()
		t.Fatal("second dial succeeded for single-connection X11 forward")
	}
	if _, _, err := forward.Accept(ctx); !errors.Is(err, x11.ErrStopped) {
		t.Fatalf("second Accept() error = %v, want ErrStopped", err)
	}
}

func TestX11ForwardRejectsInvalidRequest(t *testing.T) {
	ctx := t.Context()
	client, _, _ := startClient(t)

	_, err := client.Listen(ctx, x11.Request{Protocol: "MIT-MAGIC-COOKIE-1"})
	if err == nil {
		t.Fatal("Listen() error = nil, want invalid request error")
	}
	if errors.Is(err, x11.ErrNoDisplay) {
		t.Fatalf("Listen() error = %v, want validation error", err)
	}
}

func TestX11ForwardConnectionCloseReleasesAccept(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	client, connection, done := startClient(t)
	forward, err := client.Listen(ctx, x11.Request{
		Protocol: "MIT-MAGIC-COOKIE-1",
		Cookie:   []byte{1},
	})
	if err != nil {
		t.Fatalf("Listen() error = %v", err)
	}

	accepted := make(chan error, 1)
	go func() {
		_, _, err := forward.Accept(ctx)
		accepted <- err
	}()
	_ = connection.Close()
	client.Close()

	select {
	case err := <-accepted:
		if !errors.Is(err, spdyrpc.ErrConnectionClosed) {
			t.Fatalf("Accept() error = %v, want ErrConnectionClosed", err)
		}
	case <-ctx.Done():
		t.Fatal("Accept() did not return after connection close")
	}
	select {
	case <-done:
		if _, err := os.Stat(forward.XauthorityPath()); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("Stat(XauthorityPath) error = %v, want ErrNotExist", err)
		}
	case <-ctx.Done():
		t.Fatal("peer Serve() did not return after connection close")
	}
}

func TestX11ForwardConcurrentAcceptAndClose(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	client, _, _ := startClient(t)
	forward, err := client.Listen(ctx, x11.Request{
		Protocol: "MIT-MAGIC-COOKIE-1",
		Cookie:   []byte{1},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer forward.Close()
	socket, err := net.DialTimeout("tcp", x11Address(t, forward.Display()), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer socket.Close()

	acceptDone := make(chan error, 1)
	go func() {
		stream, _, err := forward.Accept(ctx)
		if err != nil {
			if errors.Is(err, context.Canceled) && ctx.Err() == nil {
				err = nil
			}
			acceptDone <- err
			return
		}
		// Leave both ends open so only Forward.Close can release this read.
		_, err = stream.Read(make([]byte, 1))
		if err == nil {
			acceptDone <- errors.New("stream could still read after closing the forward")
			return
		}
		acceptDone <- nil
	}()
	if err := forward.Close(); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-acceptDone:
		if err != nil {
			t.Fatal(err)
		}
	case <-ctx.Done():
		t.Fatal("a concurrent Accept kept a stream open after Forward.Close")
	}
}

func startClient(t *testing.T) (*x11spdy.Client, *spdyrpc.Connection, <-chan error) {
	t.Helper()
	clientTransport, serverTransport := net.Pipe()
	connection, err := spdyrpc.NewServerConnection(t.Context(), clientTransport)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = connection.Close() })
	server, err := spdyrpc.NewClientConnection(t.Context(), serverTransport)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = server.Close() })
	if err := x11spdy.RegisterServer(server); err != nil {
		t.Fatal(err)
	}
	client, err := x11spdy.NewClient(connection)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = connection.Close()
		client.Close()
	})
	done := make(chan error, 1)
	go func() { done <- server.Serve() }()
	go func() { _ = connection.Serve() }()
	return client, connection, done
}

func x11Address(t *testing.T, display string) string {
	t.Helper()
	host, rest, ok := strings.Cut(display, ":")
	if !ok {
		t.Fatalf("display = %q", display)
	}
	number, _, ok := strings.Cut(rest, ".")
	if !ok {
		t.Fatalf("display = %q", display)
	}
	value, err := strconv.Atoi(number)
	if err != nil {
		t.Fatalf("display number %q: %v", number, err)
	}
	return net.JoinHostPort(host, strconv.Itoa(6000+value))
}

func readExactly(t *testing.T, r io.Reader, n int) string {
	t.Helper()
	buf := make([]byte, n)
	if _, err := io.ReadFull(r, buf); err != nil {
		t.Fatalf("ReadFull() error = %v", err)
	}
	return string(buf)
}
