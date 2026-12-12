package podssh_test

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	cryptossh "golang.org/x/crypto/ssh"
	protocol "xiaoshiai.cn/kube-ssh/extension-protocol"
	"xiaoshiai.cn/kube-ssh/pkg/podssh/backend"
	"xiaoshiai.cn/kube-ssh/pkg/sshprotocol"
)

func TestPodExtensionRequestEnvironmentAndChannel(t *testing.T) {
	backend := newExtensionTestBackend()
	operations := make(chan sshprotocol.Operation, 4)
	address := startPodSSHServer(t, backend, func(operation sshprotocol.Operation) (sshprotocol.FinishOperation, error) {
		operations <- operation
		return func(sshprotocol.OperationResult) {}, nil
	})
	client := dialPodSSH(t, address)
	defer client.Close()

	x11Channels := client.HandleChannelOpen("x11")
	session, err := client.NewSession()
	if err != nil {
		t.Fatal(err)
	}
	defer session.Close()

	payload := cryptossh.Marshal(struct {
		SingleConnection bool
		AuthProtocol     string
		AuthCookie       string
		Screen           uint32
	}{false, "MIT-MAGIC-COOKIE-1", "00112233445566778899aabbccddeeff", 0})
	ok, err := session.SendRequest("x11-req", true, payload)
	if err != nil || !ok {
		t.Fatalf("x11-req accepted = %v, error = %v", ok, err)
	}

	var channel cryptossh.Channel
	select {
	case newChannel := <-x11Channels:
		accepted, requests, err := newChannel.Accept()
		if err != nil {
			t.Fatal(err)
		}
		channel = accepted
		go cryptossh.DiscardRequests(requests)
		buffer := make([]byte, len("ping"))
		if _, err := io.ReadFull(channel, buffer); err != nil {
			t.Fatal(err)
		}
		if string(buffer) != "ping" {
			t.Fatalf("x11 channel read = %q, want ping", buffer)
		}
		if _, err := channel.Write([]byte("pong")); err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("extension did not open an x11 channel")
	}

	output, err := session.Output("env")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(output), "DISPLAY=127.0.0.1:10.0") {
		t.Fatalf("session command = %q, want injected DISPLAY", output)
	}
	if !strings.Contains(string(output), "XAUTHORITY=/tmp/kube-ssh-xauth") {
		t.Fatalf("session command = %q, want injected XAUTHORITY", output)
	}

	operation := <-operations
	if operation.ChannelType != sshprotocol.ChannelSession || operation.RequestType != "x11-req" {
		t.Fatalf("request operation = %+v", operation)
	}

	_ = session.Close()
	select {
	case sessionID := <-backend.sessionClosed:
		if sessionID == "" {
			t.Fatal("extension session closed without session id")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("extension did not receive ext.session_closed")
	}

	// Active x11 streams keep running after the session ends.
	if _, err := channel.Write([]byte("after-close")); err != nil {
		t.Fatalf("write after session close: %v", err)
	}
	buffer := make([]byte, len("after-close"))
	if _, err := io.ReadFull(channel, buffer); err != nil {
		t.Fatalf("read after session close: %v", err)
	}
	if string(buffer) != "after-close" {
		t.Fatalf("channel echo after session close = %q", buffer)
	}
	_ = channel.Close()
}

func TestPodExtensionSubsystem(t *testing.T) {
	backend := newExtensionTestBackend()
	address := startPodSSHServer(t, backend, func(sshprotocol.Operation) (sshprotocol.FinishOperation, error) {
		return func(sshprotocol.OperationResult) {}, nil
	})
	client := dialPodSSH(t, address)
	defer client.Close()

	session, err := client.NewSession()
	if err != nil {
		t.Fatal(err)
	}
	defer session.Close()
	stdin, err := session.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	stdout, err := session.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := session.RequestSubsystem("test@xiaoshiai.cn"); err != nil {
		t.Fatalf("RequestSubsystem() error = %v", err)
	}
	if _, err := io.WriteString(stdin, "hello"); err != nil {
		t.Fatal(err)
	}
	if err := stdin.Close(); err != nil {
		t.Fatal(err)
	}
	output, err := io.ReadAll(stdout)
	if err != nil {
		t.Fatal(err)
	}
	if string(output) != "subsystem:hello" {
		t.Fatalf("subsystem output = %q", output)
	}
}

func TestPodExtensionRequestDeniedKeepsSessionUsable(t *testing.T) {
	backend := newExtensionTestBackend()
	address := startPodSSHServer(t, backend, func(operation sshprotocol.Operation) (sshprotocol.FinishOperation, error) {
		if operation.RequestType == "x11-req" {
			return func(sshprotocol.OperationResult) {}, errors.New("extension denied")
		}
		return func(sshprotocol.OperationResult) {}, nil
	})
	client := dialPodSSH(t, address)
	defer client.Close()

	session, err := client.NewSession()
	if err != nil {
		t.Fatal(err)
	}
	defer session.Close()
	payload := cryptossh.Marshal(struct {
		SingleConnection bool
		AuthProtocol     string
		AuthCookie       string
		Screen           uint32
	}{false, "MIT-MAGIC-COOKIE-1", "00112233445566778899aabbccddeeff", 0})
	ok, err := session.SendRequest("x11-req", true, payload)
	if err != nil {
		t.Fatal(err)
	}
	if ok {
		t.Fatal("x11-req accepted by denying authorizer")
	}
	output, err := session.Output("env")
	if err != nil {
		t.Fatal(err)
	}
	if len(output) == 0 {
		t.Fatal("session did not run after denied extension request")
	}
}

func dialPodSSH(t *testing.T, address string) *cryptossh.Client {
	t.Helper()
	client, err := cryptossh.Dial("tcp", address, &cryptossh.ClientConfig{
		User:            "default.notebook",
		Auth:            []cryptossh.AuthMethod{cryptossh.Password("secret")},
		HostKeyCallback: cryptossh.InsecureIgnoreHostKey(),
		Timeout:         time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	return client
}

func newExtensionTestBackend() *extensionTestBackend {
	return &extensionTestBackend{sessionClosed: make(chan string, 1)}
}

type extensionTestBackend struct {
	backend.Backend

	mu            sync.Mutex
	command       []string
	sessionClosed chan string
}

func (b *extensionTestBackend) Exec(_ context.Context, request backend.ExecRequest) (int, error) {
	b.mu.Lock()
	b.command = append([]string(nil), request.Command...)
	b.mu.Unlock()
	_, _ = fmt.Fprintln(request.Stdout, request.Command)
	return 0, nil
}

func (b *extensionTestBackend) Extension(ctx context.Context, _ backend.ExtensionRequest) (backend.ExtensionProcess, error) {
	gatewaySide, extensionSide := net.Pipe()
	handler := &extensionTestHandler{backend: b}
	go func() {
		_ = protocol.Serve(ctx, extensionSide, handler)
	}()
	return &extensionTestProcess{conn: gatewaySide, handler: handler}, nil
}

type extensionTestHandler struct {
	backend *extensionTestBackend
}

func (h *extensionTestHandler) HandleRequest(ctx context.Context, conn protocol.ServerConn, input protocol.RequestInput) protocol.RequestReply {
	if input.RequestType != "x11-req" {
		return protocol.RequestReply{}
	}
	go func() {
		time.Sleep(50 * time.Millisecond)
		remote, err := conn.OpenChannel(ctx, input.ChannelID, "x11", cryptossh.Marshal(struct {
			OriginHost string
			OriginPort uint32
		}{OriginHost: "127.0.0.1", OriginPort: 1234}))
		if err != nil {
			return
		}
		defer remote.Close()
		_, _ = remote.Write([]byte("ping"))
		buffer := make([]byte, len("pong"))
		if _, err := io.ReadFull(remote, buffer); err != nil {
			return
		}
		for {
			echo := make([]byte, 1024)
			n, err := remote.Read(echo)
			if n > 0 {
				_, _ = remote.Write(echo[:n])
			}
			if err != nil {
				return
			}
		}
	}()
	return protocol.RequestReply{
		Accepted: true,
		EnvOverrides: map[string]string{
			"DISPLAY":    "127.0.0.1:10.0",
			"XAUTHORITY": "/tmp/kube-ssh-xauth",
		},
	}
}

func (h *extensionTestHandler) HandleSessionClosed(sessionID string) {
	h.backend.sessionClosed <- sessionID
}

func (h *extensionTestHandler) HandleChannelOpen(_ context.Context, conn protocol.ServerConn, channel *protocol.IncomingChannel) {
	if channel.ChannelType == "" {
		_ = channel.Reject(protocol.ErrorNotFound, "unsupported channel")
		return
	}
	if err := channel.Confirm(); err != nil {
		return
	}
	data, _ := io.ReadAll(channel)
	_, _ = channel.Write(append([]byte("subsystem:"), data...))
	_ = conn.SendChannelExit(channel.ChannelID, 0)
	_ = channel.CloseWrite()
}

type extensionTestProcess struct {
	conn    net.Conn
	handler *extensionTestHandler
}

func (p *extensionTestProcess) Stdin() io.WriteCloser { return p.conn }
func (p *extensionTestProcess) Stdout() io.ReadCloser { return p.conn }
func (p *extensionTestProcess) Stderr() string        { return "" }
func (p *extensionTestProcess) Wait() error           { return nil }
func (p *extensionTestProcess) Close() error          { return p.conn.Close() }

var _ backend.Backend = (*extensionTestBackend)(nil)
var _ backend.ExtensionProcess = (*extensionTestProcess)(nil)
