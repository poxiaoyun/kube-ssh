package helper

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"sync"

	cryptossh "golang.org/x/crypto/ssh"
	protocol "xiaoshiai.cn/kube-ssh/extension-protocol"
	"xiaoshiai.cn/kube-ssh/pkg/extension"
	"xiaoshiai.cn/kube-ssh/pkg/ioproxy"
)

const builtinAgentSocketName = "agent.sock"

// ServeBuiltin runs the helper's built-in extension host. The gateway starts it
// once per SSH connection and uses it for sftp, scp, dial, agent forwarding,
// and remote forwarding.
func ServeBuiltin(ctx context.Context, stdin io.ReadCloser, stdout io.WriteCloser) error {
	handler := newBuiltinHandler()
	defer handler.Close()
	return protocol.Serve(ctx, protocol.NewStdioConn(stdin, stdout), handler)
}

type builtinHandler struct {
	mu      sync.Mutex
	agents  map[string]*builtinAgent
	remotes map[uint32]*builtinRemote
	closed  bool
}

func newBuiltinHandler() *builtinHandler {
	return &builtinHandler{
		agents:  make(map[string]*builtinAgent),
		remotes: make(map[uint32]*builtinRemote),
	}
}

// HandleRequest serves agent forwarding and remote forwarding setup requests.
func (h *builtinHandler) HandleRequest(ctx context.Context, conn protocol.ServerConn, input protocol.RequestInput) protocol.RequestReply {
	switch input.RequestType {
	case extension.BuiltinAgent:
		socketPath, err := h.listenAgent(ctx, conn, input.ChannelID, input.SessionID)
		if err != nil {
			slog.WarnContext(ctx, "start built-in agent forwarding", "err", err)
			return protocol.RequestReply{}
		}
		return protocol.RequestReply{
			Accepted:     true,
			EnvOverrides: map[string]string{"SSH_AUTH_SOCK": socketPath},
		}
	case extension.BuiltinTCPIPForward:
		var request struct {
			BindAddr string
			BindPort uint32
		}
		if err := cryptossh.Unmarshal(input.Payload, &request); err != nil {
			slog.WarnContext(ctx, "decode tcpip-forward request", "err", err)
			return protocol.RequestReply{}
		}
		actualPort, err := h.listenRemote(ctx, conn, input.ChannelID, request.BindAddr, request.BindPort)
		if err != nil {
			slog.WarnContext(ctx, "start built-in remote forwarding", "err", err)
			return protocol.RequestReply{}
		}
		return protocol.RequestReply{
			Accepted:     true,
			ReplyPayload: cryptossh.Marshal(struct{ Port uint32 }{Port: actualPort}),
		}
	case extension.BuiltinCancelTCPIPForward:
		var request struct {
			BindAddr string
			BindPort uint32
		}
		if err := cryptossh.Unmarshal(input.Payload, &request); err != nil {
			slog.WarnContext(ctx, "decode cancel-tcpip-forward request", "err", err)
			return protocol.RequestReply{}
		}
		h.cancelRemote(request.BindAddr, request.BindPort)
		return protocol.RequestReply{Accepted: true}
	default:
		return protocol.RequestReply{}
	}
}

// HandleChannelOpen serves sftp, scp, and dial byte streams.
func (h *builtinHandler) HandleChannelOpen(ctx context.Context, conn protocol.ServerConn, channel *protocol.IncomingChannel) {
	switch channel.ChannelType {
	case extension.BuiltinSFTP:
		if err := channel.Confirm(); err != nil {
			return
		}
		if err := RunSFTP(ctx, channel); err != nil {
			slog.WarnContext(ctx, "serve sftp", "err", err)
		}
	case extension.BuiltinSCP:
		argv, err := extension.DecodeCommand(channel.Data)
		if err != nil {
			if rejectErr := channel.Reject(protocol.ErrorInvalidArgument, "invalid scp command"); rejectErr != nil {
				slog.WarnContext(ctx, "reject scp channel", "err", rejectErr)
			}
			return
		}
		if err := channel.Confirm(); err != nil {
			return
		}
		code := 0
		if err := RunSCP(ctx, argv, channel); err != nil {
			code = 1
			slog.WarnContext(ctx, "serve scp", "err", err)
		}
		if err := conn.SendChannelExit(channel.ChannelID, code); err != nil {
			slog.WarnContext(ctx, "report scp exit", "err", err)
		}
	case extension.BuiltinDial:
		request, err := extension.DecodeDialRequest(channel.Data)
		if err != nil {
			if rejectErr := channel.Reject(protocol.ErrorInvalidArgument, "invalid dial request"); rejectErr != nil {
				slog.WarnContext(ctx, "reject dial channel", "err", rejectErr)
			}
			return
		}
		if err := channel.Confirm(); err != nil {
			return
		}
		if err := RunDial(ctx, request.Host, uint(request.Port), channel); err != nil {
			slog.WarnContext(ctx, "serve dial", "err", err)
		}
	default:
		if err := channel.Reject(protocol.ErrorNotFound, "unsupported built-in channel"); err != nil {
			slog.WarnContext(ctx, "reject built-in channel", "err", err)
		}
	}
}

// HandleSessionClosed removes the agent socket and pending remote listeners
// owned by the session. Streams that already reached the gateway continue.
func (h *builtinHandler) HandleSessionClosed(sessionID string) {
	h.mu.Lock()
	agent := h.agents[sessionID]
	delete(h.agents, sessionID)
	h.mu.Unlock()
	if agent != nil {
		agent.close()
	}
}

// Close releases every built-in listener and socket.
func (h *builtinHandler) Close() {
	h.mu.Lock()
	if h.closed {
		h.mu.Unlock()
		return
	}
	h.closed = true
	agents := make([]*builtinAgent, 0, len(h.agents))
	for _, agent := range h.agents {
		agents = append(agents, agent)
	}
	h.agents = nil
	remotes := make([]*builtinRemote, 0, len(h.remotes))
	for _, remote := range h.remotes {
		remotes = append(remotes, remote)
	}
	h.remotes = nil
	h.mu.Unlock()
	for _, agent := range agents {
		agent.close()
	}
	for _, remote := range remotes {
		remote.close()
	}
}

type builtinAgent struct {
	listener  net.Listener
	dir       string
	channelID uint32
	sessionID string
}

func (a *builtinAgent) close() {
	if a.listener != nil {
		_ = a.listener.Close()
	}
	if a.dir != "" {
		_ = os.RemoveAll(a.dir)
	}
}

func (h *builtinHandler) listenAgent(ctx context.Context, conn protocol.ServerConn, channelID uint32, sessionID string) (string, error) {
	dir, err := os.MkdirTemp(builtinStateDir(), "kube-ssh-agent-")
	if err != nil {
		return "", err
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		_ = os.RemoveAll(dir)
		return "", err
	}
	socketPath := filepath.Join(dir, builtinAgentSocketName)
	listener, err := net.Listen("unix", socketPath)
	if err != nil {
		_ = os.RemoveAll(dir)
		return "", err
	}
	h.mu.Lock()
	if h.closed {
		h.mu.Unlock()
		_ = listener.Close()
		_ = os.RemoveAll(dir)
		return "", errors.New("built-in extension host is closed")
	}
	if _, exists := h.agents[sessionID]; exists {
		h.mu.Unlock()
		_ = listener.Close()
		_ = os.RemoveAll(dir)
		return "", fmt.Errorf("agent forwarding already exists for session %q", sessionID)
	}
	agent := &builtinAgent{listener: listener, dir: dir, channelID: channelID, sessionID: sessionID}
	h.agents[sessionID] = agent
	h.mu.Unlock()
	go h.acceptAgent(ctx, conn, agent)
	return socketPath, nil
}

func (h *builtinHandler) acceptAgent(ctx context.Context, conn protocol.ServerConn, agent *builtinAgent) {
	for {
		accepted, err := agent.listener.Accept()
		if err != nil {
			return
		}
		go func() {
			defer accepted.Close()
			unixConn, ok := accepted.(*net.UnixConn)
			if !ok {
				return
			}
			channel, err := conn.OpenChannel(ctx, agent.channelID, extension.BuiltinAgentChannel, nil)
			if err != nil {
				return
			}
			defer channel.Close()
			if err := ioproxy.Proxy(ctx, unixConn, channel); err != nil {
				slog.WarnContext(ctx, "proxy agent stream", "err", err)
			}
		}()
	}
}

type builtinRemote struct {
	listener      net.Listener
	requestedBind string
	actualBind    string
	actualPort    uint32
	channelID     uint32
	closeOnce     sync.Once
}

func (r *builtinRemote) close() {
	r.closeOnce.Do(func() {
		_ = r.listener.Close()
	})
}

func (h *builtinHandler) listenRemote(ctx context.Context, conn protocol.ServerConn, channelID uint32, bindHost string, bindPort uint32) (uint32, error) {
	if bindPort > 65535 {
		return 0, fmt.Errorf("port must be between 0 and 65535")
	}
	requestedBind := net.JoinHostPort(bindHost, strconv.FormatUint(uint64(bindPort), 10))
	listener, err := net.Listen("tcp", requestedBind)
	if err != nil {
		return 0, err
	}
	actualBind := listener.Addr().String()
	_, actualPortText, err := net.SplitHostPort(actualBind)
	if err != nil {
		_ = listener.Close()
		return 0, err
	}
	actualPort, err := strconv.ParseUint(actualPortText, 10, 32)
	if err != nil {
		_ = listener.Close()
		return 0, err
	}
	remote := &builtinRemote{
		listener:      listener,
		requestedBind: requestedBind,
		actualBind:    actualBind,
		actualPort:    uint32(actualPort),
		channelID:     channelID,
	}
	h.mu.Lock()
	if h.closed {
		h.mu.Unlock()
		_ = listener.Close()
		return 0, errors.New("built-in extension host is closed")
	}
	if _, exists := h.remotes[channelID]; exists {
		h.mu.Unlock()
		_ = listener.Close()
		return 0, fmt.Errorf("remote forwarding already exists for channel %d", channelID)
	}
	h.remotes[channelID] = remote
	h.mu.Unlock()
	go h.acceptRemote(ctx, conn, remote)
	return remote.actualPort, nil
}

func (h *builtinHandler) cancelRemote(bindHost string, bindPort uint32) {
	bind := net.JoinHostPort(bindHost, strconv.FormatUint(uint64(bindPort), 10))
	h.mu.Lock()
	for channelID, remote := range h.remotes {
		if remote.requestedBind == bind || remote.actualBind == bind {
			delete(h.remotes, channelID)
			remote.close()
		}
	}
	h.mu.Unlock()
}

func (h *builtinHandler) acceptRemote(ctx context.Context, conn protocol.ServerConn, remote *builtinRemote) {
	for {
		accepted, err := remote.listener.Accept()
		if err != nil {
			return
		}
		go func() {
			defer accepted.Close()
			tcpConn, ok := accepted.(*net.TCPConn)
			if !ok {
				return
			}
			connectedHost, connectedPort := splitHostPort(remote.actualBind)
			originHost, originPort := splitHostPort(tcpConn.RemoteAddr().String())
			extraData := cryptossh.Marshal(struct {
				ConnectedAddress string
				ConnectedPort    uint32
				OriginAddress    string
				OriginPort       uint32
			}{
				ConnectedAddress: connectedHost,
				ConnectedPort:    connectedPort,
				OriginAddress:    originHost,
				OriginPort:       originPort,
			})
			channel, err := conn.OpenChannel(ctx, remote.channelID, extension.BuiltinForwardedTCPIPChannel, extraData)
			if err != nil {
				return
			}
			defer channel.Close()
			if err := ioproxy.Proxy(ctx, tcpConn, channel); err != nil {
				slog.WarnContext(ctx, "proxy remote-forward stream", "err", err)
			}
		}()
	}
}

func builtinStateDir() string {
	return os.Getenv("XDG_RUNTIME_DIR")
}

func splitHostPort(address string) (string, uint32) {
	host, portText, err := net.SplitHostPort(address)
	if err != nil {
		return address, 0
	}
	port, err := strconv.ParseUint(portText, 10, 32)
	if err != nil {
		return host, 0
	}
	return host, uint32(port)
}

var _ protocol.ServerHandler = (*builtinHandler)(nil)
