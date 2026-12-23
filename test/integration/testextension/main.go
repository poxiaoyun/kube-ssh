// Command testextension is a container extension used by kube-ssh integration
// tests. It accepts one custom request, listens on a loopback port, and opens
// a reverse custom channel for every application connection.
package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/signal"
	"strconv"
	"sync"
	"syscall"

	"github.com/hashicorp/yamux"
	"golang.org/x/crypto/ssh"
	protocol "xiaoshiai.cn/kube-ssh/extension-protocol"
	"xiaoshiai.cn/kube-ssh/pkg/ioproxy"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := run(ctx); err != nil {
		os.Exit(2)
	}
}

func run(ctx context.Context) error {
	conn := protocol.NewStdioConn(os.Stdin, os.Stdout)
	if _, _, err := protocol.Accept(conn, func(hello protocol.Hello) (string, error) {
		if hello.Protocol != protocol.Version {
			return "", fmt.Errorf("unsupported extension protocol %q", hello.Protocol)
		}
		return protocol.ModeYamux, nil
	}); err != nil {
		return err
	}
	mux, err := yamux.Server(conn, protocol.YamuxConfig())
	if err != nil {
		return err
	}
	defer mux.Close()
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	go func() {
		select {
		case <-ctx.Done():
			_ = mux.Close()
		case <-mux.CloseChan():
			cancel()
		}
	}()

	raw, err := mux.AcceptStream()
	if err != nil {
		return err
	}
	request := protocol.WrapYamuxStream(raw)
	if _, err := protocol.ReadPayload(request); err != nil {
		return err
	}
	listener, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		return protocol.WriteReply(request, nil, err)
	}
	defer listener.Close()
	display := "127.0.0.1:" + strconv.Itoa(listener.Addr().(*net.TCPAddr).Port-6000) + ".0"
	reply := ssh.Marshal(struct{ Reply, Env []byte }{Env: []byte("DISPLAY=" + display + "\x00XAUTHORITY=/tmp/kube-ssh-integration-xauth")})
	if err := protocol.WriteReply(request, reply, nil); err != nil {
		return err
	}

	var active sync.WaitGroup
	acceptDone := make(chan struct{})
	go func() {
		defer close(acceptDone)
		for {
			application, err := listener.AcceptTCP()
			if err != nil {
				return
			}
			active.Go(func() { proxy(ctx, mux, application) })
		}
	}()
	var extra [1]byte
	n, err := io.ReadFull(request, extra[:])
	_ = listener.Close()
	<-acceptDone
	if errors.Is(err, io.EOF) {
		err = request.CloseWrite()
	} else if n != 0 {
		err = errors.New("unexpected data after x11 request")
	}
	if err != nil {
		cancel()
	}
	active.Wait()
	return err
}

func proxy(ctx context.Context, mux *yamux.Session, application *net.TCPConn) {
	defer application.Close()
	raw, err := mux.OpenStream()
	if err != nil {
		return
	}
	remote := protocol.WrapYamuxStream(raw)
	defer remote.Close()
	origin := application.RemoteAddr().(*net.TCPAddr).AddrPort()
	data := ssh.Marshal(struct {
		Host string
		Port uint32
	}{Host: origin.Addr().Unmap().String(), Port: uint32(origin.Port())})
	open := ssh.Marshal(struct {
		Type string
		Data []byte
	}{Type: "custom-chan@example.test", Data: data})
	if err := protocol.WritePayload(remote, open); err != nil {
		return
	}
	if _, err := protocol.ReadReply(remote); err != nil {
		return
	}
	_ = ioproxy.Proxy(ctx, application, remote)
}
