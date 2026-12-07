package backend

import (
	"context"
	"errors"
	"io"
	"net"
	"strconv"
	"strings"
	"testing"
	"time"

	helperpkg "xiaoshiai.cn/kube-ssh/pkg/podssh/backend/helper"
	"xiaoshiai.cn/kube-ssh/pkg/x11"
)

func TestX11ForwardAcquireHelperFailure(t *testing.T) {
	cause := errors.New("helper unavailable")
	b := NewExecutor(testTransport{execHelper: func(context.Context, HelperExecRequest) (int, error) {
		return 1, cause
	}})
	_, err := b.X11Forward(context.Background(), podTargetFixture(), x11.Request{
		Protocol: "MIT-MAGIC-COOKIE-1",
		Cookie:   []byte{1},
	})
	if !errors.Is(err, cause) {
		t.Fatalf("X11Forward() error = %v, want %v", err, cause)
	}
}

func TestX11ForwardServesHelperConnection(t *testing.T) {
	b := NewExecutor(testTransport{
		execHelper: func(ctx context.Context, req HelperExecRequest) (int, error) {
			if got := req.Command; len(got) != 1 || got[0] != helperpkg.CommandServe {
				t.Fatalf("helper command = %#v", got)
			}
			return 0, helperpkg.ServeConnection(ctx, req.Stdin.(io.ReadCloser), req.Stdout.(io.WriteCloser))
		},
	})

	forward, err := b.X11Forward(context.Background(), podTargetFixture(), x11.Request{
		Protocol: "MIT-MAGIC-COOKIE-1",
		Cookie:   []byte{1, 2, 3, 4},
	})
	if err != nil {
		t.Fatalf("X11Forward() error = %v", err)
	}

	address := x11Address(t, forward.Display())
	conn, err := net.DialTimeout("tcp", address, time.Second)
	if err != nil {
		t.Fatalf("Dial() error = %v", err)
	}
	defer conn.Close()

	stream, origin, err := forward.Accept(context.Background())
	if err != nil {
		t.Fatalf("Accept() error = %v", err)
	}
	defer stream.Close()
	if origin.Host != "127.0.0.1" || origin.Port == 0 {
		t.Fatalf("origin = %+v", origin)
	}

	if _, err := conn.Write([]byte("hello")); err != nil {
		t.Fatalf("conn Write() error = %v", err)
	}
	if got := readX11Exactly(t, stream, len("hello")); got != "hello" {
		t.Fatalf("stream read = %q", got)
	}
	if _, err := stream.Write([]byte("world")); err != nil {
		t.Fatalf("stream Write() error = %v", err)
	}
	if got := readX11Exactly(t, conn, len("world")); got != "world" {
		t.Fatalf("conn read = %q", got)
	}

	if err := forward.StopAccepting(); err != nil {
		t.Fatalf("StopAccepting() error = %v", err)
	}
	if _, err := conn.Write([]byte("after-stop")); err != nil {
		t.Fatalf("active conn Write() error = %v", err)
	}
	if got := readX11Exactly(t, stream, len("after-stop")); got != "after-stop" {
		t.Fatalf("active stream read = %q", got)
	}
	if second, err := net.DialTimeout("tcp", address, 100*time.Millisecond); err == nil {
		_ = second.Close()
		t.Fatal("second dial succeeded after StopAccepting")
	}

	if err := forward.Close(); err != nil {
		t.Fatalf("Close() error = %v", err)
	}
	buf := make([]byte, 1)
	if _, err := stream.Read(buf); err == nil {
		t.Fatal("stream remained readable after Close")
	}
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

func readX11Exactly(t *testing.T, r io.Reader, n int) string {
	t.Helper()
	buf := make([]byte, n)
	if _, err := io.ReadFull(r, buf); err != nil {
		t.Fatalf("ReadFull() error = %v", err)
	}
	return string(buf)
}
