package extensionprotocol_test

import (
	"context"
	"errors"
	"io"
	"net"
	"testing"
	"time"

	protocol "xiaoshiai.cn/kube-ssh/extension-protocol"
)

type testHandler struct {
	onRequest       func(context.Context, protocol.ServerConn, protocol.RequestInput) protocol.RequestReply
	onSessionClosed func(string)
	onChannel       func(context.Context, protocol.ServerConn, *protocol.IncomingChannel)
}

func (h *testHandler) HandleRequest(ctx context.Context, conn protocol.ServerConn, input protocol.RequestInput) protocol.RequestReply {
	if h.onRequest == nil {
		return protocol.RequestReply{Accepted: false}
	}
	return h.onRequest(ctx, conn, input)
}

func (h *testHandler) HandleSessionClosed(sessionID string) {
	if h.onSessionClosed != nil {
		h.onSessionClosed(sessionID)
	}
}

func (h *testHandler) HandleChannelOpen(ctx context.Context, conn protocol.ServerConn, channel *protocol.IncomingChannel) {
	if h.onChannel == nil {
		_ = channel.Reject(protocol.ErrorNotFound, "unsupported")
		return
	}
	h.onChannel(ctx, conn, channel)
}

func TestClientServerRoundTrip(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	gatewayConn, extensionConn := net.Pipe()

	sessionClosed := make(chan string, 1)
	outboundReceived := make(chan *protocol.IncomingChannel, 1)
	outboundEchoDone := make(chan string, 1)

	handler := &testHandler{
		onRequest: func(ctx context.Context, conn protocol.ServerConn, input protocol.RequestInput) protocol.RequestReply {
			go func() {
				remote, err := conn.OpenChannel(ctx, input.ChannelID, "x11", []byte("origin"))
				if err != nil {
					return
				}
				defer remote.Close()
				_, _ = io.WriteString(remote, "ping")
				_ = remote.CloseWrite()
				got, _ := io.ReadAll(remote)
				outboundEchoDone <- string(got)
			}()
			return protocol.RequestReply{
				Accepted:     true,
				ReplyPayload: []byte("ok-reply"),
				EnvOverrides: map[string]string{"DISPLAY": "127.0.0.1:10.0"},
			}
		},
		onSessionClosed: func(sessionID string) {
			sessionClosed <- sessionID
		},
		onChannel: func(_ context.Context, conn protocol.ServerConn, channel *protocol.IncomingChannel) {
			if channel.ChannelType == "missing" {
				_ = channel.Reject(protocol.ErrorNotFound, "not ready")
				return
			}
			if err := channel.Confirm(); err != nil {
				return
			}
			data, _ := io.ReadAll(channel)
			_, _ = channel.Write(append([]byte("echo:"), data...))
			_ = conn.SendChannelExit(channel.ChannelID, 7)
			_ = channel.CloseWrite()
		},
	}

	serverDone := make(chan error, 1)
	go func() {
		serverDone <- protocol.Serve(ctx, extensionConn, handler)
	}()

	client, err := protocol.NewClient(ctx, gatewayConn, func(_ context.Context, channel *protocol.IncomingChannel) {
		outboundReceived <- channel
		if err := channel.Confirm(); err != nil {
			return
		}
		got, _ := io.ReadAll(channel)
		_, _ = io.WriteString(channel, "pong:"+string(got))
		_ = channel.CloseWrite()
	})
	if err != nil {
		t.Fatalf("NewClient() error = %v", err)
	}
	defer client.Close()

	authChannelID := client.AllocateChannelID()
	reply, err := client.Request(ctx, protocol.RequestInput{
		ChannelID:   authChannelID,
		SessionID:   "s-1",
		RequestType: "x11-req",
		Payload:     []byte("raw-payload"),
	})
	if err != nil {
		t.Fatalf("Request() error = %v", err)
	}
	if !reply.Accepted || string(reply.ReplyPayload) != "ok-reply" || reply.EnvOverrides["DISPLAY"] != "127.0.0.1:10.0" {
		t.Fatalf("unexpected reply = %+v", reply)
	}
	inbound := <-outboundReceived
	if inbound.ChannelType != "x11" || inbound.ParentChannelID != authChannelID || string(inbound.Data) != "origin" {
		t.Fatalf("inbound channel = %+v", inbound)
	}
	if got := <-outboundEchoDone; got != "pong:ping" {
		t.Fatalf("outbound echo = %q, want pong:ping", got)
	}

	if err := client.NotifySessionClosed("s-1"); err != nil {
		t.Fatalf("NotifySessionClosed() error = %v", err)
	}
	if got := <-sessionClosed; got != "s-1" {
		t.Fatalf("sessionClosed = %q, want s-1", got)
	}

	if _, err := client.OpenChannel(ctx, protocol.ChannelOpenRequest{ChannelType: "missing", SessionID: "s-bad"}); err == nil {
		t.Fatal("OpenChannel(missing) succeeded, want error")
	} else if protocol.ErrorCodeOf(err) != protocol.ErrorNotFound {
		t.Fatalf("OpenChannel(missing) error code = %v", protocol.ErrorCodeOf(err))
	}

	remote, err := client.OpenChannel(ctx, protocol.ChannelOpenRequest{ChannelType: "wayland@xiaoshiai.cn", SessionID: "s-2"})
	if err != nil {
		t.Fatalf("OpenChannel() error = %v", err)
	}
	if remote.ID == authChannelID {
		t.Fatalf("data channel reused authorization channel id %d", authChannelID)
	}
	if _, err := io.WriteString(remote, "hello"); err != nil {
		t.Fatal(err)
	}
	if err := remote.CloseWrite(); err != nil {
		t.Fatal(err)
	}
	out, err := io.ReadAll(remote)
	if err != nil {
		t.Fatal(err)
	}
	if string(out) != "echo:hello" {
		t.Fatalf("stream output = %q, want echo:hello", out)
	}
	if code := <-remote.Exit; code != 7 {
		t.Fatalf("exitCode = %d, want 7", code)
	}
	_ = remote.Close()

	if err := client.Close(); err != nil {
		t.Fatalf("Close() error = %v", err)
	}
	if err := <-serverDone; err != nil && !errors.Is(err, context.Canceled) {
		t.Fatalf("Serve() error = %v", err)
	}
}
