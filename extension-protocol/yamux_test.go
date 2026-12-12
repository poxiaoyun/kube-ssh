package extensionprotocol_test

import (
	"errors"
	"io"
	"net"
	"testing"
	"time"

	"github.com/hashicorp/yamux"
	protocol "xiaoshiai.cn/kube-ssh/extension-protocol"
)

func TestYamuxStreamClose(t *testing.T) {
	clientConn, serverConn := net.Pipe()
	client, err := yamux.Client(clientConn, protocol.YamuxConfig())
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	server, err := yamux.Server(serverConn, protocol.YamuxConfig())
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	raw, err := client.OpenStream()
	if err != nil {
		t.Fatal(err)
	}
	peer, err := server.AcceptStream()
	if err != nil {
		t.Fatal(err)
	}
	local := protocol.WrapYamuxStream(raw)
	deadline := time.Now().Add(5 * time.Second)
	_ = local.SetDeadline(deadline)
	_ = peer.SetDeadline(deadline)
	if err := local.CloseWrite(); err != nil {
		t.Fatal(err)
	}
	var b [1]byte
	if _, err := peer.Read(b[:]); !errors.Is(err, io.EOF) {
		t.Fatalf("peer read = %v, want EOF from local half-close", err)
	}
	if _, err := io.WriteString(peer, "r"); err != nil {
		t.Fatal(err)
	}
	if _, err := io.ReadFull(local, b[:]); err != nil || b[0] != 'r' {
		t.Fatalf("local read after half-close = %q, %v", b, err)
	}
	read := make(chan error, 1)
	go func() {
		_, err := local.Read(b[:])
		read <- err
	}()
	if err := local.Close(); err != nil {
		t.Fatal(err)
	}
	if err := <-read; !errors.Is(err, net.ErrClosed) {
		t.Fatalf("local read after full close = %v, want net.ErrClosed", err)
	}
}
