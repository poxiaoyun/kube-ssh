// Package spdy adapts X11 forwarding to an existing SPDY RPC connection.
package spdy

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strconv"
	"sync"

	"k8s.io/streaming/pkg/httpstream"
	"xiaoshiai.cn/kube-ssh/pkg/spdyrpc"
	"xiaoshiai.cn/kube-ssh/pkg/x11"
)

const (
	methodX11Listen         = "x11.listen"
	methodX11Stop           = "x11.stop"
	streamTypeX11Connection = "x11.connection"
	originHostHeader        = "originHost"
	originPortHeader        = "originPort"
)

type x11ListenRequest struct {
	Protocol         string `json:"protocol"`
	Cookie           []byte `json:"cookie"`
	Screen           uint32 `json:"screen"`
	SingleConnection bool   `json:"singleConnection"`
}

type x11ListenResponse struct {
	Display        string `json:"display"`
	XauthorityPath string `json:"xauthorityPath"`
}

type server struct {
	connection *spdyrpc.Connection

	mu       sync.Mutex
	listener *x11.Listener
}

// RegisterServer installs the X11 listener RPCs before the connection starts
// serving. The connection owns the server and all of its work.
func RegisterServer(connection *spdyrpc.Connection) error {
	s := &server{connection: connection}
	if err := connection.Register(methodX11Listen, spdyrpc.HandlerFunc(s.handleListen)); err != nil {
		return err
	}
	return connection.Register(methodX11Stop, spdyrpc.HandlerFunc(s.handleStop))
}

func (s *server) handleListen(_ context.Context, payload spdyrpc.RawMessage) (any, error) {
	request := x11ListenRequest{}
	if err := json.Unmarshal(payload, &request); err != nil {
		return nil, err
	}
	x11Request := x11.Request{
		Protocol:         request.Protocol,
		Cookie:           request.Cookie,
		Screen:           request.Screen,
		SingleConnection: request.SingleConnection,
	}
	listener, err := x11.Listen(x11Request)
	if err != nil {
		return nil, err
	}
	s.mu.Lock()
	if s.listener != nil {
		s.mu.Unlock()
		_ = listener.Close()
		return nil, fmt.Errorf("x11 listener already exists")
	}
	s.listener = listener
	s.mu.Unlock()
	if err := s.connection.Go(func(ctx context.Context) error {
		s.run(ctx, listener)
		return nil
	}); err != nil {
		s.mu.Lock()
		if s.listener == listener {
			s.listener = nil
		}
		s.mu.Unlock()
		_ = listener.Close()
		return nil, err
	}
	return x11ListenResponse{
		Display:        listener.Display(),
		XauthorityPath: listener.XauthorityPath(),
	}, nil
}

func (s *server) handleStop(_ context.Context, payload spdyrpc.RawMessage) (any, error) {
	if len(payload) > 0 {
		if err := json.Unmarshal(payload, &struct{}{}); err != nil {
			return nil, err
		}
	}
	s.mu.Lock()
	listener := s.listener
	s.mu.Unlock()
	if listener != nil {
		return nil, listener.StopAccepting()
	}
	return nil, nil
}

func (s *server) run(ctx context.Context, listener *x11.Listener) {
	defer func() { _ = listener.StopAccepting() }()
	for {
		stream, origin, err := listener.Accept(ctx)
		if err != nil {
			switch {
			case errors.Is(err, x11.ErrStopped), errors.Is(err, context.Canceled):
				return
			case errors.Is(err, x11.ErrConnectionLimit):
				slog.WarnContext(ctx, "x11 connection limit reached")
				continue
			default:
				return
			}
		}
		headers := http.Header{}
		headers.Set(spdyrpc.StreamTypeHeader, streamTypeX11Connection)
		headers.Set(originHostHeader, origin.Host)
		headers.Set(originPortHeader, strconv.FormatUint(uint64(origin.Port), 10))
		if err := s.connection.ForwardStream(stream, headers); err != nil {
			return
		}
	}
}

// Client opens a remote X11 display and receives its streams on a shared
// connection. Use NewClient to install its stream handler.
type Client struct {
	connection *spdyrpc.Connection

	mu      sync.Mutex
	forward *x11Listener
}

// NewClient registers the X11 data stream handler on connection.
func NewClient(connection *spdyrpc.Connection) (*Client, error) {
	c := &Client{connection: connection}
	if err := connection.RegisterStreamHandler(streamTypeX11Connection, c.handleStream); err != nil {
		return nil, err
	}
	return c, nil
}

// Listen opens the peer's X11 display. Each connection can open one display.
func (c *Client) Listen(ctx context.Context, request x11.Request) (x11.Forward, error) {
	forward := &x11Listener{
		client:   c,
		single:   request.SingleConnection,
		incoming: spdyrpc.NewIncomingStreams[x11.Origin](c.connection),
		active:   make(map[*clientStream]struct{}),
	}
	c.mu.Lock()
	if c.forward != nil {
		c.mu.Unlock()
		return nil, fmt.Errorf("x11 forward already exists")
	}
	c.forward = forward
	c.mu.Unlock()

	response := x11ListenResponse{}
	err := c.call(ctx, methodX11Listen, x11ListenRequest{
		Protocol:         request.Protocol,
		Cookie:           request.Cookie,
		Screen:           request.Screen,
		SingleConnection: request.SingleConnection,
	}, &response)
	if err != nil {
		c.removeIfMatch(forward)
		forward.closeLocal(err)
		return nil, err
	}
	forward.display = response.Display
	forward.xauthorityPath = response.XauthorityPath
	return forward, nil
}

func (c *Client) call(ctx context.Context, method string, in, out any) error {
	err := c.connection.Call(ctx, method, in, out)
	if err != nil {
		select {
		case <-c.connection.Closed():
			return spdyrpc.ErrConnectionClosed
		default:
		}
		if errors.Is(err, io.EOF) || errors.Is(err, io.ErrClosedPipe) {
			return spdyrpc.ErrConnectionClosed
		}
		return err
	}
	return nil
}

func (c *Client) removeIfMatch(forward *x11Listener) {
	c.mu.Lock()
	if c.forward == forward {
		c.forward = nil
	}
	c.mu.Unlock()
}

func (c *Client) handleStream(stream httpstream.Stream) error {
	headers := stream.Headers()
	portText := headers.Get(originPortHeader)
	port, err := strconv.ParseUint(portText, 10, 32)
	if err != nil {
		return fmt.Errorf("invalid x11 origin port %q: %w", portText, err)
	}
	c.mu.Lock()
	forward := c.forward
	c.mu.Unlock()
	if forward == nil {
		_ = stream.Reset()
		return nil
	}
	var endErr error
	if forward.single {
		endErr = x11.ErrStopped
	}
	origin := x11.Origin{Host: headers.Get(originHostHeader), Port: uint32(port)}
	forward.incoming.Deliver(stream, origin, endErr)
	return nil
}

// Close releases local streams and wakes pending accepts after the owner
// closes the shared connection. It is idempotent.
func (c *Client) Close() {
	c.mu.Lock()
	forward := c.forward
	c.forward = nil
	c.mu.Unlock()
	if forward != nil {
		forward.closeLocal(spdyrpc.ErrConnectionClosed)
	}
}

// x11Listener is the client-side x11.Forward returned by Listen.
type x11Listener struct {
	client         *Client
	single         bool
	display        string
	xauthorityPath string
	incoming       *spdyrpc.IncomingStreams[x11.Origin]

	mu       sync.Mutex
	active   map[*clientStream]struct{}
	closeErr error

	stopOnce  sync.Once
	stopErr   error
	closeOnce sync.Once
}

type clientStream struct {
	spdyrpc.HalfCloseStream
	listener *x11Listener
}

func (s *clientStream) Close() error {
	err := s.HalfCloseStream.Close()
	s.listener.mu.Lock()
	delete(s.listener.active, s)
	s.listener.mu.Unlock()
	return err
}

// Display returns the full DISPLAY value.
func (f *x11Listener) Display() string { return f.display }

// XauthorityPath returns the helper-created Xauthority path.
func (f *x11Listener) XauthorityPath() string { return f.xauthorityPath }

// Accept waits for the next container-side X11 connection.
func (f *x11Listener) Accept(ctx context.Context) (x11.Stream, x11.Origin, error) {
	stream, origin, err := f.incoming.Accept(ctx)
	if err != nil {
		return nil, x11.Origin{}, err
	}

	f.mu.Lock()
	// Close may have detached the active streams after we dequeued this one.
	if err := f.closeErr; err != nil {
		f.mu.Unlock()
		_ = stream.Close()
		return nil, x11.Origin{}, err
	}
	accepted := &clientStream{HalfCloseStream: stream, listener: f}
	f.active[accepted] = struct{}{}
	f.mu.Unlock()
	return accepted, origin, nil
}

// StopAccepting stops the helper listener without closing accepted streams.
func (f *x11Listener) StopAccepting() error {
	f.stopOnce.Do(func() {
		f.incoming.Stop(x11.ErrStopped)
		f.stopErr = f.client.call(context.Background(), methodX11Stop, struct{}{}, nil)
		if errors.Is(f.stopErr, spdyrpc.ErrConnectionClosed) {
			f.stopErr = nil
		}
	})
	return f.stopErr
}

// Close releases local streams and requests that the peer stop accepting.
// The RPC runs in the background so Close can return while the peer is busy.
func (f *x11Listener) Close() error {
	if f.closeLocal(context.Canceled) {
		go func() { _ = f.StopAccepting() }()
	}
	return nil
}

func (f *x11Listener) closeLocal(err error) bool {
	closed := false
	f.closeOnce.Do(func() {
		closed = true
		f.mu.Lock()
		f.closeErr = err
		active := f.active
		f.active = nil
		f.mu.Unlock()

		f.incoming.Stop(err)
		for stream := range active {
			_ = stream.Close()
		}
	})
	return closed
}

var _ x11.Forward = (*x11Listener)(nil)
