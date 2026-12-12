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
	protocol "xiaoshiai.cn/kube-ssh/extension-protocol"
	"xiaoshiai.cn/kube-ssh/pkg/ioproxy"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	handler := &handler{listeners: make(map[string]listenerState)}
	err := protocol.Serve(ctx, protocol.NewStdioConn(os.Stdin, os.Stdout), handler)
	handler.Close()
	if err != nil {
		os.Exit(2)
	}
}

type handler struct {
	mu        sync.Mutex
	listeners map[string]listenerState
}

type listenerState struct {
	listener  net.Listener
	channelID uint32
}

func (h *handler) HandleRequest(ctx context.Context, conn protocol.ServerConn, input protocol.RequestInput) protocol.RequestReply {
	if input.RequestType != "x11-req" {
		return protocol.RequestReply{}
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return protocol.RequestReply{}
	}
	port := listener.Addr().(*net.TCPAddr).Port
	display := "127.0.0.1:" + strconv.Itoa(port-6000) + ".0"
	h.mu.Lock()
	h.listeners[input.SessionID] = listenerState{listener: listener, channelID: input.ChannelID}
	h.mu.Unlock()
	go h.accept(ctx, conn, listener, input.ChannelID)
	return protocol.RequestReply{
		Accepted: true,
		EnvOverrides: map[string]string{
			"DISPLAY":    display,
			"XAUTHORITY": "/tmp/kube-ssh-e2e-xauth",
		},
	}
}

func (h *handler) HandleSessionClosed(sessionID string) {
	h.mu.Lock()
	state := h.listeners[sessionID]
	delete(h.listeners, sessionID)
	h.mu.Unlock()
	if state.listener != nil {
		_ = state.listener.Close()
	}
}

func (h *handler) HandleChannelOpen(_ context.Context, _ protocol.ServerConn, channel *protocol.IncomingChannel) {
	_ = channel.Reject(protocol.ErrorNotFound, "unsupported channel")
}

func (h *handler) Close() {
	h.mu.Lock()
	listeners := make([]net.Listener, 0, len(h.listeners))
	for _, state := range h.listeners {
		listeners = append(listeners, state.listener)
	}
	h.listeners = nil
	h.mu.Unlock()
	for _, listener := range listeners {
		_ = listener.Close()
	}
}

func (h *handler) accept(ctx context.Context, conn protocol.ServerConn, listener net.Listener, channelID uint32) {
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
			remote, err := conn.OpenChannel(ctx, channelID, "x11", cryptossh.Marshal(struct {
				OriginHost string
				OriginPort uint32
			}{OriginHost: "127.0.0.1", OriginPort: 0}))
			if err != nil {
				return
			}
			defer remote.Close()
			_ = ioproxy.Proxy(ctx, applicationConn, remote)
		}()
	}
}
