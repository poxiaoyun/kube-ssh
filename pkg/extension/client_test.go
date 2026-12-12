package extension_test

import (
	"context"
	"io"
	"net"
	"testing"
	"time"

	"github.com/hashicorp/yamux"
	"xiaoshiai.cn/kube-ssh/pkg/extension"
)

type testHandler struct {
	onRequest       func(context.Context, extension.ServerConn, extension.RequestInput) extension.RequestReply
	onSessionClosed func(string)
	onStream        func(context.Context, extension.ServerConn, extension.StreamOpenHeader, *extension.Stream)
}

func (h *testHandler) HandleRequest(ctx context.Context, conn extension.ServerConn, input extension.RequestInput) extension.RequestReply {
	if h.onRequest == nil {
		return extension.RequestReply{Accepted: false}
	}
	return h.onRequest(ctx, conn, input)
}

func (h *testHandler) HandleSessionClosed(sessionID string) {
	if h.onSessionClosed != nil {
		h.onSessionClosed(sessionID)
	}
}

func (h *testHandler) HandleStream(ctx context.Context, conn extension.ServerConn, header extension.StreamOpenHeader, stream *extension.Stream) {
	if h.onStream == nil {
		_ = extension.WriteFrame(stream, extension.StreamAck{OK: false, Error: "unsupported"})
		return
	}
	h.onStream(ctx, conn, header, stream)
}

func TestNewClientRejectsProtocolVersionMismatch(t *testing.T) {
	gatewayConn, extensionConn := net.Pipe()
	defer gatewayConn.Close()
	go func() {
		config := yamux.DefaultConfig()
		config.LogOutput = io.Discard
		session, err := yamux.Server(extensionConn, config)
		if err != nil {
			return
		}
		defer session.Close()
		stream, err := session.AcceptStream()
		if err != nil {
			return
		}
		_ = extension.WriteFrame(stream, extension.ControlMessage{
			Type:            extension.TypeHello,
			ProtocolVersion: "v0",
		})
	}()
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()
	if _, err := extension.NewClient(ctx, gatewayConn, gatewayConn, nil); err == nil {
		t.Fatal("NewClient() accepted an unsupported protocol version")
	}
}

func TestClientServerRoundTripAllFourPrimitives(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	toServerR, toServerW := io.Pipe()
	fromServerR, fromServerW := io.Pipe()

	sessionClosed := make(chan string, 1)
	outboundReceived := make(chan extension.OpenChannelHeader, 1)
	outboundEchoDone := make(chan string, 1)

	handler := &testHandler{
		onRequest: func(ctx context.Context, conn extension.ServerConn, input extension.RequestInput) extension.RequestReply {
			go func() {
				stream, err := conn.OpenChannel(ctx, "x11", []byte("origin"))
				if err != nil {
					return
				}
				defer stream.Close()
				_, _ = io.WriteString(stream, "ping")
				_ = stream.CloseWrite()
				got, _ := io.ReadAll(stream)
				outboundEchoDone <- string(got)
			}()
			return extension.RequestReply{
				Accepted:     true,
				ReplyPayload: []byte("ok-reply"),
				EnvOverrides: map[string]string{"DISPLAY": "127.0.0.1:10.0"},
			}
		},
		onSessionClosed: func(sessionID string) {
			sessionClosed <- sessionID
		},
		onStream: func(_ context.Context, conn extension.ServerConn, header extension.StreamOpenHeader, stream *extension.Stream) {
			if header.Name == "missing" {
				_ = extension.WriteFrame(stream, extension.StreamAck{OK: false, Error: "not ready"})
				return
			}
			_ = extension.WriteFrame(stream, extension.StreamAck{OK: true})
			data, _ := io.ReadAll(stream)
			_, _ = stream.Write(append([]byte("echo:"), data...))
			_ = conn.SendStreamExit(header.SessionID, 7)
			_ = stream.CloseWrite()
		},
	}

	serverDone := make(chan error, 1)
	go func() {
		serverDone <- extension.Serve(ctx, toServerR, fromServerW, handler)
	}()

	client, err := extension.NewClient(ctx, toServerW, fromServerR, func(header extension.OpenChannelHeader, stream *extension.Stream) {
		defer stream.Close()
		outboundReceived <- header
		_ = extension.WriteFrame(stream, extension.StreamAck{OK: true})
		got, _ := io.ReadAll(stream)
		_, _ = io.WriteString(stream, "pong:"+string(got))
		_ = stream.CloseWrite()
	})
	if err != nil {
		t.Fatalf("NewClient() error = %v", err)
	}
	defer client.Close()

	// 1. ext.request + 4. ext.open_channel with half-close
	reply, err := client.Request(ctx, extension.RequestInput{
		Scope:       extension.ScopeSession,
		SessionID:   "s-1",
		RequestType: "x11-req",
		WantReply:   true,
		Payload:     []byte("raw-payload"),
	})
	if err != nil {
		t.Fatalf("Request() error = %v", err)
	}
	if !reply.Accepted || string(reply.ReplyPayload) != "ok-reply" || reply.EnvOverrides["DISPLAY"] != "127.0.0.1:10.0" {
		t.Fatalf("unexpected reply = %+v", reply)
	}
	if gotHeader := <-outboundReceived; gotHeader.ChannelType != "x11" || string(gotHeader.ExtraData) != "origin" {
		t.Fatalf("outbound header = %+v", gotHeader)
	}
	if got := <-outboundEchoDone; got != "pong:ping" {
		t.Fatalf("outbound echo = %q, want pong:ping", got)
	}

	// 2. ext.session_closed
	if err := client.NotifySessionClosed("s-1"); err != nil {
		t.Fatalf("NotifySessionClosed() error = %v", err)
	}
	if got := <-sessionClosed; got != "s-1" {
		t.Fatalf("sessionClosed = %q, want s-1", got)
	}

	// 3. ext.stream handshake failure
	if _, _, _, err := client.OpenStream(ctx, extension.StreamOpenHeader{
		Kind:      extension.StreamKindSubsystem,
		Name:      "missing",
		SessionID: "s-bad",
	}); err == nil {
		t.Fatal("OpenStream(missing) succeeded, want error")
	}

	// 3b. ext.stream success + half-close + ext.stream_exit
	stream, exitCh, cleanup, err := client.OpenStream(ctx, extension.StreamOpenHeader{
		Kind:      extension.StreamKindSubsystem,
		Name:      "wayland@xiaoshiai.cn",
		SessionID: "s-2",
	})
	if err != nil {
		t.Fatalf("OpenStream() error = %v", err)
	}
	defer cleanup()
	if _, err := io.WriteString(stream, "hello"); err != nil {
		t.Fatal(err)
	}
	if err := stream.CloseWrite(); err != nil {
		t.Fatal(err)
	}
	out, err := io.ReadAll(stream)
	if err != nil {
		t.Fatal(err)
	}
	if string(out) != "echo:hello" {
		t.Fatalf("stream output = %q, want echo:hello", out)
	}
	if code := <-exitCh; code != 7 {
		t.Fatalf("exitCode = %d, want 7", code)
	}

	_ = client.Close()
	if err := <-serverDone; err != nil {
		t.Fatalf("Serve() error = %v", err)
	}
}
