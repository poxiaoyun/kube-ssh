package podssh_test

import (
	"context"
	"io"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	cryptossh "golang.org/x/crypto/ssh"
	"xiaoshiai.cn/kube-ssh/pkg/podssh/backend"
	"xiaoshiai.cn/kube-ssh/pkg/sshprotocol"
	"xiaoshiai.cn/kube-ssh/pkg/target"
	"xiaoshiai.cn/kube-ssh/pkg/x11"
)

func TestX11RequestInjectsDisplayAndServesChannel(t *testing.T) {
	executor := &execBackend{}
	forward := newTestX11Forward(true)
	backendWithX11 := &x11TestBackend{execBackend: executor, forward: forward}
	operations := make(chan sshprotocol.Operation, 1)
	address := startPodSSHServer(t, backendWithX11, func(operation sshprotocol.Operation) (sshprotocol.FinishOperation, error) {
		operations <- operation
		return func(sshprotocol.OperationResult) {}, nil
	})
	client, err := cryptossh.Dial("tcp", address, &cryptossh.ClientConfig{
		User:            "default.notebook",
		Auth:            []cryptossh.AuthMethod{cryptossh.Password("secret")},
		HostKeyCallback: cryptossh.InsecureIgnoreHostKey(),
		Timeout:         time.Second,
	})
	if err != nil {
		t.Fatalf("Dial() error = %v", err)
	}
	defer client.Close()

	x11Channels := client.HandleChannelOpen("x11")
	session, err := client.NewSession()
	if err != nil {
		t.Fatalf("NewSession() error = %v", err)
	}
	defer session.Close()

	payload := cryptossh.Marshal(struct {
		SingleConnection bool
		AuthProtocol     string
		AuthCookie       string
		Screen           uint32
	}{true, "MIT-MAGIC-COOKIE-1", "00112233", 0})
	ok, err := session.SendRequest(sshprotocol.RequestX11, true, payload)
	if err != nil || !ok {
		t.Fatalf("x11-req accepted = %v, error = %v", ok, err)
	}
	operation := <-operations
	if operation.RequestType != sshprotocol.RequestX11 || !operation.X11SingleConnection || operation.X11Screen != 0 {
		t.Fatalf("operation = %+v", operation)
	}

	pipeClient, pipeServer := net.Pipe()
	defer pipeClient.Close()
	forward.streams <- pipeStream{Conn: pipeServer}

	var newChannel cryptossh.NewChannel
	select {
	case newChannel = <-x11Channels:
	case <-time.After(time.Second):
		t.Fatal("x11 channel was not opened")
	}
	channel, requests, err := newChannel.Accept()
	if err != nil {
		t.Fatalf("Accept() error = %v", err)
	}
	defer channel.Close()
	go cryptossh.DiscardRequests(requests)

	if _, err := pipeClient.Write([]byte("hello")); err != nil {
		t.Fatalf("pipe Write() error = %v", err)
	}
	if got := readX11Exactly(t, channel, len("hello")); got != "hello" {
		t.Fatalf("channel read = %q", got)
	}
	if _, err := channel.Write([]byte("world")); err != nil {
		t.Fatalf("channel Write() error = %v", err)
	}
	if got := readX11Exactly(t, pipeClient, len("world")); got != "world" {
		t.Fatalf("pipe read = %q", got)
	}

	output, err := session.Output("true")
	if err != nil {
		t.Fatalf("Output() error = %v", err)
	}
	if string(output) != "pod\n" {
		t.Fatalf("output = %q", output)
	}
	command := strings.Join(executor.Command(), " ")
	if !strings.Contains(command, "DISPLAY=127.0.0.1:10.0") {
		t.Fatalf("command = %q, missing DISPLAY", command)
	}
	if !strings.Contains(command, "XAUTHORITY=test-auth") {
		t.Fatalf("command = %q, missing XAUTHORITY", command)
	}
}

func TestX11RequestDeniedDoesNotFailSession(t *testing.T) {
	executor := &execBackend{}
	address := startPodSSHServer(t, executor, func(operation sshprotocol.Operation) (sshprotocol.FinishOperation, error) {
		if operation.RequestType == sshprotocol.RequestX11 {
			return nil, context.Canceled
		}
		return func(sshprotocol.OperationResult) {}, nil
	})
	client, err := cryptossh.Dial("tcp", address, &cryptossh.ClientConfig{
		User:            "default.notebook",
		Auth:            []cryptossh.AuthMethod{cryptossh.Password("secret")},
		HostKeyCallback: cryptossh.InsecureIgnoreHostKey(),
		Timeout:         time.Second,
	})
	if err != nil {
		t.Fatalf("Dial() error = %v", err)
	}
	defer client.Close()
	session, err := client.NewSession()
	if err != nil {
		t.Fatalf("NewSession() error = %v", err)
	}
	defer session.Close()
	payload := cryptossh.Marshal(struct {
		SingleConnection bool
		AuthProtocol     string
		AuthCookie       string
		Screen           uint32
	}{false, "MIT-MAGIC-COOKIE-1", "00", 0})
	ok, err := session.SendRequest(sshprotocol.RequestX11, true, payload)
	if err != nil {
		t.Fatalf("SendRequest() error = %v", err)
	}
	if ok {
		t.Fatal("x11-req accepted by denying authorizer")
	}
	if output, err := session.Output("true"); err != nil || string(output) != "pod\n" {
		t.Fatalf("session after denied x11 output = %q, error = %v", output, err)
	}
}

type x11TestBackend struct {
	*execBackend
	forward x11.Forward
}

func (b *x11TestBackend) X11Forward(context.Context, *target.Target, x11.Request) (x11.Forward, error) {
	return b.forward, nil
}

type testX11Forward struct {
	single  bool
	streams chan x11.Stream
	stopped chan struct{}
	once    sync.Once
}

func newTestX11Forward(single bool) *testX11Forward {
	return &testX11Forward{
		single:  single,
		streams: make(chan x11.Stream, 1),
		stopped: make(chan struct{}),
	}
}

func (f *testX11Forward) Display() string { return "127.0.0.1:10.0" }

func (f *testX11Forward) XauthorityPath() string { return "test-auth" }

func (f *testX11Forward) Accept(ctx context.Context) (x11.Stream, x11.Origin, error) {
	select {
	case stream := <-f.streams:
		if f.single {
			_ = f.StopAccepting()
		}
		return stream, x11.Origin{Host: "127.0.0.1", Port: 1234}, nil
	case <-f.stopped:
		return nil, x11.Origin{}, x11.ErrStopped
	case <-ctx.Done():
		return nil, x11.Origin{}, ctx.Err()
	}
}

func (f *testX11Forward) StopAccepting() error {
	f.once.Do(func() { close(f.stopped) })
	return nil
}

func (f *testX11Forward) Close() error {
	_ = f.StopAccepting()
	return nil
}

type pipeStream struct {
	net.Conn
}

func (p pipeStream) CloseWrite() error { return nil }

func readX11Exactly(t *testing.T, r io.Reader, n int) string {
	t.Helper()
	buf := make([]byte, n)
	if _, err := io.ReadFull(r, buf); err != nil {
		t.Fatalf("ReadFull() error = %v", err)
	}
	return string(buf)
}

var _ backend.Backend = (*x11TestBackend)(nil)
var _ x11.Forward = (*testX11Forward)(nil)
var _ x11.Stream = pipeStream{}
