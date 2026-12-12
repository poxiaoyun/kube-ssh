// Command testextension is a container extension used by kube-ssh e2e tests. It
// accepts one x11-req, listens on a loopback display, and opens an x11 channel
// for every application connection.
package main

import (
	"context"
	"net"
	"os"
	"os/signal"
	"strconv"
	"sync"
	"syscall"

	cryptossh "golang.org/x/crypto/ssh"
	"xiaoshiai.cn/kube-ssh/pkg/extension"
	"xiaoshiai.cn/kube-ssh/pkg/ioproxy"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	handler := &handler{listeners: make(map[string]net.Listener)}
	err := extension.Serve(ctx, os.Stdin, os.Stdout, handler)
	handler.Close()
	if err != nil {
		os.Exit(2)
	}
}

type handler struct {
	mu        sync.Mutex
	listeners map[string]net.Listener
}

func (h *handler) HandleRequest(ctx context.Context, conn extension.ServerConn, input extension.RequestInput) extension.RequestReply {
	if input.RequestType != "x11-req" {
		return extension.RequestReply{}
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return extension.RequestReply{}
	}
	port := listener.Addr().(*net.TCPAddr).Port
	display := "127.0.0.1:" + strconv.Itoa(port-6000) + ".0"
	h.mu.Lock()
	h.listeners[input.SessionID] = listener
	h.mu.Unlock()
	go h.accept(ctx, conn, listener)
	return extension.RequestReply{
		Accepted: true,
		EnvOverrides: map[string]string{
			"DISPLAY":    display,
			"XAUTHORITY": "/tmp/kube-ssh-e2e-xauth",
		},
	}
}

func (h *handler) HandleSessionClosed(sessionID string) {
	h.mu.Lock()
	listener := h.listeners[sessionID]
	delete(h.listeners, sessionID)
	h.mu.Unlock()
	if listener != nil {
		_ = listener.Close()
	}
}

func (h *handler) HandleStream(_ context.Context, _ extension.ServerConn, _ extension.StreamOpenHeader, stream *extension.Stream) {
	_ = extension.WriteFrame(stream, extension.StreamAck{OK: false, Error: "unsupported stream"})
}

func (h *handler) Close() {
	h.mu.Lock()
	listeners := make([]net.Listener, 0, len(h.listeners))
	for _, listener := range h.listeners {
		listeners = append(listeners, listener)
	}
	h.listeners = nil
	h.mu.Unlock()
	for _, listener := range listeners {
		_ = listener.Close()
	}
}

func (h *handler) accept(ctx context.Context, conn extension.ServerConn, listener net.Listener) {
	for {
		application, err := listener.Accept()
		if err != nil {
			return
		}
		go func() {
			defer application.Close()
			applicationConn, ok := application.(*net.TCPConn)
			if !ok {
				return
			}
			stream, err := conn.OpenChannel(ctx, "x11", cryptossh.Marshal(struct {
				OriginHost string
				OriginPort uint32
			}{OriginHost: "127.0.0.1", OriginPort: 0}))
			if err != nil {
				return
			}
			_ = ioproxy.Proxy(ctx, applicationConn, stream)
		}()
	}
}
