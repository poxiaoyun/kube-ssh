package podssh_test

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/hashicorp/yamux"
	cryptossh "golang.org/x/crypto/ssh"
	protocol "xiaoshiai.cn/kube-ssh/extension-protocol"
	"xiaoshiai.cn/kube-ssh/pkg/backend"
	"xiaoshiai.cn/kube-ssh/pkg/podssh"
	"xiaoshiai.cn/kube-ssh/pkg/sshprotocol"
)

func TestPodExtensionRequestEnvironmentAndChannel(t *testing.T) {
	payload := cryptossh.Marshal(struct {
		SingleConnection bool
		AuthProtocol     string
		AuthCookie       string
		Screen           uint32
	}{false, "MIT-MAGIC-COOKIE-1", "00112233445566778899aabbccddeeff", 0})
	origin := cryptossh.Marshal(struct {
		Host string
		Port uint32
	}{"127.0.0.1", 1234})
	stopped := make(chan struct{}, 1)
	backend := &extensionTestBackend{serve: func(mux *yamux.Session, initial *yamux.Stream, request []byte) (int, error) {
		if !bytes.Equal(request, payload) {
			return 1, errors.New("helper received a different X11 request payload")
		}
		reply := cryptossh.Marshal(struct{ Reply, Env []byte }{
			Env: []byte("DISPLAY=127.0.0.1:10.0\x00XAUTHORITY=/tmp/kube-ssh-xauth"),
		})
		if err := protocol.WriteReply(initial, reply, nil); err != nil {
			return 1, err
		}
		wrongType, err := mux.OpenStream()
		if err != nil {
			return 1, err
		}
		defer wrongType.Close()
		if err := protocol.WritePayload(wrongType, cryptossh.Marshal(struct {
			Type string
			Data []byte
		}{"not-x11@example.test", origin})); err != nil {
			return 1, err
		}
		if _, err := protocol.ReadReply(wrongType); err == nil || !strings.Contains(err.Error(), "cannot open channel") {
			return 1, fmt.Errorf("open non-X11 channel under x11-req = %v", err)
		}
		// A reverse stream that has not sent its header cannot block another open.
		pending, err := mux.OpenStream()
		if err != nil {
			return 1, err
		}
		defer pending.Close()
		reverse, err := mux.OpenStream()
		if err != nil {
			return 1, err
		}
		defer reverse.Close()
		if err := protocol.WritePayload(reverse, cryptossh.Marshal(struct {
			Type string
			Data []byte
		}{"x11", origin})); err != nil {
			return 1, err
		}
		if _, err := protocol.ReadReply(reverse); err != nil {
			return 1, err
		}
		if _, err := io.WriteString(reverse, "ping"); err != nil {
			return 1, err
		}
		var pong [len("pong")]byte
		if _, err := io.ReadFull(reverse, pong[:]); err != nil {
			return 1, err
		}
		if string(pong[:]) != "pong" {
			return 1, fmt.Errorf("X11 response = %q, want pong", pong)
		}
		// The setup stream closes to stop admission; active streams can still drain.
		var extra [1]byte
		n, err := initial.Read(extra[:])
		if n != 0 || err != io.EOF {
			return 1, fmt.Errorf("X11 setup stream read = (%d, %v), want EOF", n, err)
		}
		if err := initial.Close(); err != nil {
			return 1, err
		}
		stopped <- struct{}{}
		if _, err := io.Copy(reverse, reverse); err != nil {
			return 1, err
		}
		return 0, nil
	}}
	operations := make(chan sshprotocol.Operation, 4)
	address := startPodSSHServer(t, backend, func(operation sshprotocol.Operation) (sshprotocol.FinishOperation, error) {
		operations <- operation
		return func(int, error) {}, nil
	})
	client := dialPodSSH(t, address)
	defer client.Close()

	x11Channels := client.HandleChannelOpen("x11")
	unexpectedChannels := client.HandleChannelOpen("not-x11@example.test")
	session, err := client.NewSession()
	if err != nil {
		t.Fatal(err)
	}
	defer session.Close()

	ok, err := session.SendRequest("x11-req", true, payload)
	if err != nil || !ok {
		t.Fatalf("x11-req accepted = %v, error = %v", ok, err)
	}

	var channel cryptossh.Channel
	select {
	case unexpected := <-unexpectedChannels:
		_ = unexpected.Reject(cryptossh.Prohibited, "unexpected channel")
		t.Fatal("x11-req opened a different SSH channel type")
	case newChannel := <-x11Channels:
		if got := newChannel.ExtraData(); !bytes.Equal(got, origin) {
			t.Fatalf("x11 channel origin = %x, want %x", got, origin)
		}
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
	case <-stopped:
	case <-time.After(5 * time.Second):
		t.Fatal("extension did not receive setup stream EOF")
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
	const exitCode = 17
	backend := &extensionTestBackend{serve: func(_ *yamux.Session, initial *yamux.Stream, request []byte) (int, error) {
		if len(request) != 0 {
			return 1, errors.New("subsystem setup payload must be empty")
		}
		if err := protocol.WriteReply(initial, nil, nil); err != nil {
			return 1, err
		}
		data, err := io.ReadAll(initial)
		if err != nil {
			return 1, err
		}
		if _, err := initial.Write(append([]byte("subsystem:"), data...)); err != nil {
			return 1, err
		}
		return exitCode, initial.Close()
	}}
	results := make(chan operationOutcome, 1)
	address := startPodSSHServer(t, backend, func(sshprotocol.Operation) (sshprotocol.FinishOperation, error) {
		return func(exitCode int, err error) { results <- operationOutcome{exitCode, err} }, nil
	})
	client := dialPodSSH(t, address)
	defer client.Close()

	channel, requests, err := client.OpenChannel("session", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer channel.Close()
	name := cryptossh.Marshal(struct{ Name string }{"test@xiaoshiai.cn"})
	if ok, err := channel.SendRequest("subsystem", true, name); err != nil || !ok {
		t.Fatalf("subsystem accepted = %v, error = %v", ok, err)
	}
	if _, err := io.WriteString(channel, "hello"); err != nil {
		t.Fatal(err)
	}
	if err := channel.CloseWrite(); err != nil {
		t.Fatal(err)
	}
	output, err := io.ReadAll(channel)
	if err != nil {
		t.Fatal(err)
	}
	if string(output) != "subsystem:hello" {
		t.Fatalf("subsystem output = %q", output)
	}
	var exits []uint32
	for request := range requests {
		if request.Type == "exit-status" {
			var result struct{ Status uint32 }
			if err := cryptossh.Unmarshal(request.Payload, &result); err != nil {
				t.Fatalf("decode subsystem exit status: %v", err)
			}
			exits = append(exits, result.Status)
		}
	}
	if len(exits) != 1 || exits[0] != exitCode {
		t.Fatalf("subsystem exit statuses = %v, want [%d]", exits, exitCode)
	}
	select {
	case result := <-results:
		if result.err != nil || result.exitCode != exitCode {
			t.Fatalf("subsystem operation result = %+v, want exit %d", result, exitCode)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("subsystem operation did not complete")
	}
}

func TestPodExtensionRequestDeniedKeepsSessionUsable(t *testing.T) {
	backend := &extensionTestBackend{}
	address := startPodSSHServer(t, backend, func(operation sshprotocol.Operation) (sshprotocol.FinishOperation, error) {
		if operation.RequestType == "x11-req" {
			return func(int, error) {}, errors.New("extension denied")
		}
		return func(int, error) {}, nil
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
	if backend.helperCalls.Load() != 0 {
		t.Fatal("helper ran for a denied extension request")
	}
}

func TestPodExtensionInboundChannelUsesDirectStdio(t *testing.T) {
	b := &extensionTestBackend{serveDirect: func(req backend.HelperExecRequest) (int, error) {
		payload, err := protocol.ReadPayload(req.Stdin)
		if err != nil {
			return 1, err
		}
		if string(payload) != "channel-extra" {
			return 1, protocol.WriteReply(req.Stdout, nil, fmt.Errorf("unexpected channel extra: %q", payload))
		}
		if err := protocol.WriteReply(req.Stdout, nil, nil); err != nil {
			return 1, err
		}
		data, err := io.ReadAll(req.Stdin)
		if err != nil {
			return 1, err
		}
		_, err = fmt.Fprintf(req.Stdout, "echo:%s", data)
		return 0, err
	}}
	client := dialPodSSH(t, startPodSSHServer(t, b, nil))
	defer client.Close()
	ch, requests, err := client.OpenChannel("test@kube-ssh", []byte("channel-extra"))
	if err != nil {
		t.Fatal(err)
	}
	defer ch.Close()
	go cryptossh.DiscardRequests(requests)
	if _, err := io.WriteString(ch, "hello"); err != nil {
		t.Fatal(err)
	}
	if err := ch.CloseWrite(); err != nil {
		t.Fatal(err)
	}
	data, err := io.ReadAll(ch)
	if err != nil || string(data) != "echo:hello" {
		t.Fatalf("channel reply = %q, %v; want echo:hello", data, err)
	}
}

func TestPodExtensionInboundChannelUsesYamux(t *testing.T) {
	b := &extensionTestBackend{serve: func(_ *yamux.Session, initial *yamux.Stream, request []byte) (int, error) {
		if string(request) != "channel-extra" {
			return 1, fmt.Errorf("unexpected channel extra: %q", request)
		}
		if err := protocol.WriteReply(initial, nil, nil); err != nil {
			return 1, err
		}
		data, err := io.ReadAll(initial)
		if err != nil {
			return 1, err
		}
		_, err = fmt.Fprintf(initial, "yamux-channel:%s", data)
		return 0, err
	}}
	client := dialPodSSH(t, startPodSSHServer(t, b, nil))
	defer client.Close()
	ch, requests, err := client.OpenChannel("test@kube-ssh", []byte("channel-extra"))
	if err != nil {
		t.Fatal(err)
	}
	defer ch.Close()
	go cryptossh.DiscardRequests(requests)
	if _, err := io.WriteString(ch, "hello"); err != nil {
		t.Fatal(err)
	}
	if err := ch.CloseWrite(); err != nil {
		t.Fatal(err)
	}
	data, err := io.ReadAll(ch)
	if err != nil || string(data) != "yamux-channel:hello" {
		t.Fatalf("channel reply = %q, %v; want yamux-channel:hello", data, err)
	}
}

func TestPodExtensionSubsystemUsesDirectStdio(t *testing.T) {
	const exitCode = 19
	b := &extensionTestBackend{serveDirect: func(req backend.HelperExecRequest) (int, error) {
		payload, err := protocol.ReadPayload(req.Stdin)
		if err != nil {
			return 1, err
		}
		if len(payload) != 0 {
			return 1, fmt.Errorf("subsystem setup payload = %q, want empty", payload)
		}
		if err := protocol.WriteReply(req.Stdout, nil, nil); err != nil {
			return 1, err
		}
		data, err := io.ReadAll(req.Stdin)
		if err != nil {
			return 1, err
		}
		_, err = fmt.Fprintf(req.Stdout, "stdio-subsystem:%s", data)
		return exitCode, err
	}}
	client := dialPodSSH(t, startPodSSHServer(t, b, nil))
	defer client.Close()

	channel, requests, err := client.OpenChannel("session", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer channel.Close()
	name := cryptossh.Marshal(struct{ Name string }{"test@xiaoshiai.cn"})
	if ok, err := channel.SendRequest("subsystem", true, name); err != nil || !ok {
		t.Fatalf("subsystem accepted = %v, error = %v", ok, err)
	}
	if _, err := io.WriteString(channel, "hello"); err != nil {
		t.Fatal(err)
	}
	if err := channel.CloseWrite(); err != nil {
		t.Fatal(err)
	}
	output, err := io.ReadAll(channel)
	if err != nil || string(output) != "stdio-subsystem:hello" {
		t.Fatalf("subsystem output = %q, %v", output, err)
	}
	var exits []uint32
	for request := range requests {
		if request.Type == "exit-status" {
			var result struct{ Status uint32 }
			if err := cryptossh.Unmarshal(request.Payload, &result); err != nil {
				t.Fatalf("decode subsystem exit status: %v", err)
			}
			exits = append(exits, result.Status)
		}
	}
	if len(exits) != 1 || exits[0] != exitCode {
		t.Fatalf("subsystem exit statuses = %v, want [%d]", exits, exitCode)
	}
}

func TestPodExtensionRequestUsesDirectStdio(t *testing.T) {
	b := &extensionTestBackend{serveDirect: func(req backend.HelperExecRequest) (int, error) {
		payload, err := protocol.ReadPayload(req.Stdin)
		if err != nil {
			return 1, err
		}
		if string(payload) != "request-payload" {
			return 1, fmt.Errorf("request setup payload = %q", payload)
		}
		reply := cryptossh.Marshal(struct{ Reply, Env []byte }{
			Reply: []byte("request-reply"),
			Env:   []byte("DISPLAY=:42"),
		})
		return 0, protocol.WriteReply(req.Stdout, reply, nil)
	}}
	client := dialPodSSH(t, startPodSSHServer(t, b, nil))
	defer client.Close()
	session, err := client.NewSession()
	if err != nil {
		t.Fatal(err)
	}
	defer session.Close()
	ok, err := session.SendRequest("test-req", true, []byte("request-payload"))
	if err != nil || !ok {
		t.Fatalf("request accepted = %v, error = %v", ok, err)
	}
	output, err := session.Output("echo $DISPLAY")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(output), "DISPLAY=:42") {
		t.Fatalf("request environment output = %q", output)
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

type extensionTestBackend struct {
	backend.Backend
	helperCalls atomic.Int32
	serve       func(*yamux.Session, *yamux.Stream, []byte) (int, error)
	serveDirect func(backend.HelperExecRequest) (int, error)
}

func (b *extensionTestBackend) Exec(_ context.Context, request backend.ExecRequest) (int, error) {
	_, err := fmt.Fprintln(request.Stdout, request.Command)
	return 0, err
}

func (b *extensionTestBackend) ExecHelper(_ context.Context, req backend.HelperExecRequest) (int, error) {
	b.helperCalls.Add(1)
	if b.serve == nil && b.serveDirect == nil {
		return 1, errors.New("unexpected helper exec")
	}
	conn := protocol.NewStdioConn(req.Stdin.(io.ReadCloser), req.Stdout.(io.WriteCloser))
	mode := protocol.ModeYamux
	if b.serveDirect != nil {
		mode = protocol.ModeStdio
	}
	if _, _, err := protocol.Accept(conn, func(protocol.Hello) (string, error) {
		return mode, nil
	}); err != nil {
		return 1, err
	}
	if mode == protocol.ModeStdio {
		return b.serveDirect(req)
	}
	config := yamux.DefaultConfig()
	config.LogOutput = io.Discard
	mux, err := yamux.Server(conn, config)
	if err != nil {
		return 1, err
	}
	defer mux.Close()
	initial, err := mux.AcceptStream()
	if err != nil {
		return 1, err
	}
	request, err := protocol.ReadPayload(initial)
	if err != nil {
		return 1, err
	}
	return b.serve(mux, initial, request)
}

var _ backend.Backend = (*extensionTestBackend)(nil)

func TestPodExtensionsDisabledRejectsChannelsRequestsAndSubsystems(t *testing.T) {
	b := &extensionTestBackend{}
	client := dialPodSSH(t, startPodSSHServerWithExtensions(t, b, nil, podssh.ExtensionOptions{Disabled: true}))
	defer client.Close()

	if _, _, err := client.OpenChannel("custom-channel@example.test", nil); err == nil {
		t.Fatal("OpenChannel() succeeded with extensions disabled")
	}

	session, err := client.NewSession()
	if err != nil {
		t.Fatal(err)
	}
	defer session.Close()
	ok, err := session.SendRequest("x11-req", true, nil)
	if err != nil {
		t.Fatalf("SendRequest(x11-req) error = %v", err)
	}
	if ok {
		t.Fatal("SendRequest(x11-req) accepted with extensions disabled")
	}
	if err := session.RequestSubsystem("custom-subsystem"); err != nil {
		t.Fatalf("RequestSubsystem() error = %v", err)
	}
	if err := session.Wait(); err == nil {
		t.Fatal("Wait() succeeded for disabled subsystem")
	}
	if calls := b.helperCalls.Load(); calls != 0 {
		t.Fatalf("ExecHelper called %d times, want 0", calls)
	}
}
