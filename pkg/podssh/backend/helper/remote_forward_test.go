package helper

import (
	"context"
	"net"
	"net/http"
	"testing"
	"time"

	"k8s.io/streaming/pkg/httpstream"
	"xiaoshiai.cn/kube-ssh/pkg/spdyrpc"
)

func TestRemoteListenRoutesEarlyStreamByRequestedBind(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	transport, peerTransport := net.Pipe()
	connection, err := spdyrpc.NewServerConnection(ctx, transport)
	if err != nil {
		t.Fatal(err)
	}
	defer connection.Close()
	peer, err := spdyrpc.NewClientConnection(ctx, peerTransport)
	if err != nil {
		t.Fatal(err)
	}
	defer peer.Close()

	client := &Client{conn: connection, closed: make(chan struct{})}
	client.remoteForward = newRemoteForwardClient(client)
	dispatched := make(chan struct{})
	if err := connection.RegisterStreamHandler("remote-forward.connection", func(stream httpstream.Stream) error {
		defer close(dispatched)
		return client.handleRemoteStream(stream)
	}); err != nil {
		t.Fatal(err)
	}
	if err := peer.Register("remote-forward.listen", spdyrpc.HandlerFunc(func(ctx context.Context, _ spdyrpc.RawMessage) (any, error) {
		headers := http.Header{}
		headers.Set(spdyrpc.StreamTypeHeader, "remote-forward.connection")
		headers.Set("remoteForwardBind", "127.0.0.1:51000")
		headers.Set("remoteForwardRequestedBind", "127.0.0.1:0")
		headers.Set("originHost", "127.0.0.1")
		headers.Set("originPort", "52000")
		if _, err := peer.CreateStream(headers); err != nil {
			return nil, err
		}
		select {
		case <-dispatched:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
		return map[string]any{"bind": "127.0.0.1:0", "actualBind": "127.0.0.1:51000", "actualPort": 51000}, nil
	})); err != nil {
		t.Fatal(err)
	}
	go func() { _ = connection.Serve() }()
	go func() { _ = peer.Serve() }()

	listener, err := client.ListenRemote(ctx, "127.0.0.1", 0)
	if err != nil {
		t.Fatalf("ListenRemote() error = %v", err)
	}
	stream, info, err := listener.Accept(ctx)
	if err != nil {
		t.Fatalf("Accept() error = %v", err)
	}
	defer stream.Close()
	if listener.ActualPort() != 51000 || info.OriginPort != 52000 {
		t.Fatalf("actual port = %d, origin port = %d", listener.ActualPort(), info.OriginPort)
	}
}
