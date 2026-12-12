package extension

import (
	"context"
	"errors"
	"fmt"
	"io"
	"sync"
	"sync/atomic"

	"github.com/hashicorp/yamux"
)

// OpenChannelHandler handles one extension-initiated ext.open_channel stream.
// The callback owns the stream lifecycle after returning.
type OpenChannelHandler func(header OpenChannelHeader, stream *Stream)

// RequestInput describes an ext.request control call from Gateway to extension.
type RequestInput struct {
	Scope       string
	SessionID   string
	RequestType string
	WantReply   bool
	Payload     []byte
}

// RequestReply carries the extension's response to an ext.request control call.
type RequestReply struct {
	Accepted     bool
	ReplyPayload []byte
	EnvOverrides map[string]string
}

// Client is the Gateway side of one yamux extension session.
type Client struct {
	session       *yamux.Session
	control       *yamux.Stream
	onOpenChannel OpenChannelHandler

	ctrlWriteMu sync.Mutex
	nextID      atomic.Uint64

	pendingMu sync.Mutex
	pending   map[uint64]chan RequestReply
	exits     map[string]chan int
	closed    bool

	hello     chan error
	done      chan struct{}
	closeOnce sync.Once
}

// NewClient starts a Gateway-side extension client over stdin and stdout, opens
// Stream #0 as the control stream, and completes the ext.hello handshake before
// accepting requests. It takes ownership of stdin and stdout.
func NewClient(ctx context.Context, stdin io.WriteCloser, stdout io.ReadCloser, onOpenChannel OpenChannelHandler) (*Client, error) {
	conn := newStdioConn(stdout, stdin)
	session, err := yamux.Client(conn, yamuxConfig())
	if err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("create extension yamux client: %w", err)
	}
	control, err := session.OpenStream()
	if err != nil {
		_ = session.Close()
		return nil, fmt.Errorf("open extension control stream: %w", err)
	}
	client := &Client{
		session:       session,
		control:       control,
		onOpenChannel: onOpenChannel,
		pending:       make(map[uint64]chan RequestReply),
		exits:         make(map[string]chan int),
		hello:         make(chan error, 1),
		done:          make(chan struct{}),
	}
	go client.readControlLoop()
	select {
	case err := <-client.hello:
		if err != nil {
			_ = client.Close()
			return nil, err
		}
		go client.acceptLoop()
		return client, nil
	case <-client.done:
		select {
		case err := <-client.hello:
			if err != nil {
				return nil, err
			}
		default:
		}
		return nil, ErrClientClosed
	case <-ctx.Done():
		_ = client.Close()
		return nil, ctx.Err()
	}
}

// Request sends one ext.request on Stream #0 and waits for ext.request_reply.
func (c *Client) Request(ctx context.Context, input RequestInput) (RequestReply, error) {
	id := c.nextID.Add(1)
	replyCh := make(chan RequestReply, 1)

	c.pendingMu.Lock()
	if c.closed {
		c.pendingMu.Unlock()
		return RequestReply{}, ErrClientClosed
	}
	c.pending[id] = replyCh
	c.pendingMu.Unlock()

	defer func() {
		c.pendingMu.Lock()
		delete(c.pending, id)
		c.pendingMu.Unlock()
	}()

	msg := ControlMessage{
		ID:          id,
		Type:        TypeRequest,
		Scope:       input.Scope,
		SessionID:   input.SessionID,
		RequestType: input.RequestType,
		WantReply:   input.WantReply,
		Payload:     input.Payload,
	}
	if err := c.writeControl(msg); err != nil {
		return RequestReply{}, c.mapError(err)
	}

	select {
	case reply, ok := <-replyCh:
		if !ok {
			return RequestReply{}, ErrClientClosed
		}
		return reply, nil
	case <-c.done:
		return RequestReply{}, ErrClientClosed
	case <-ctx.Done():
		return RequestReply{}, ctx.Err()
	}
}

// NotifySessionClosed sends a one-way ext.session_closed notification on Stream #0.
func (c *Client) NotifySessionClosed(sessionID string) error {
	if sessionID == "" {
		return nil
	}
	return c.mapError(c.writeControl(ControlMessage{
		Type:      TypeSessionClosed,
		SessionID: sessionID,
	}))
}

// OpenStream opens a new yamux data stream, writes header, and waits for the
// extension's StreamAck before returning the raw stream. When header.SessionID
// is non-empty, the returned exit channel receives the extension's ext.stream_exit
// code (or closes when the control stream closes).
func (c *Client) OpenStream(ctx context.Context, header StreamOpenHeader) (*Stream, <-chan int, func(), error) {
	if err := ctx.Err(); err != nil {
		return nil, nil, nil, err
	}
	var exitCh chan int
	cleanupExit := func() {}
	if header.SessionID != "" {
		exitCh = make(chan int, 1)
		c.pendingMu.Lock()
		if c.closed {
			c.pendingMu.Unlock()
			return nil, nil, nil, ErrClientClosed
		}
		c.exits[header.SessionID] = exitCh
		c.pendingMu.Unlock()
		cleanupExit = func() {
			c.pendingMu.Lock()
			if current, ok := c.exits[header.SessionID]; ok && current == exitCh {
				delete(c.exits, header.SessionID)
			}
			c.pendingMu.Unlock()
		}
	}

	raw, err := c.session.OpenStream()
	if err != nil {
		cleanupExit()
		return nil, nil, nil, c.mapError(err)
	}
	wrapped := WrapStream(raw)

	stop := context.AfterFunc(ctx, func() { _ = wrapped.Close() })
	defer stop()

	if err := WriteFrame(wrapped, header); err != nil {
		_ = wrapped.Close()
		cleanupExit()
		return nil, nil, nil, c.mapError(err)
	}
	var ack StreamAck
	if err := ReadFrame(wrapped, &ack); err != nil {
		_ = wrapped.Close()
		cleanupExit()
		if ctx.Err() != nil {
			return nil, nil, nil, ctx.Err()
		}
		return nil, nil, nil, c.mapError(err)
	}
	if !ack.OK {
		_ = wrapped.Close()
		cleanupExit()
		if ack.Error != "" {
			return nil, nil, nil, fmt.Errorf("extension rejected stream %s/%s: %s", header.Kind, header.Name, ack.Error)
		}
		return nil, nil, nil, fmt.Errorf("extension rejected stream %s/%s", header.Kind, header.Name)
	}
	return wrapped, exitCh, cleanupExit, nil
}

// Done returns a channel that is closed when the client session shuts down.
func (c *Client) Done() <-chan struct{} {
	return c.done
}

// Close closes the yamux session and unblocks any pending requests. It is idempotent.
func (c *Client) Close() error {
	c.closeOnce.Do(func() {
		c.pendingMu.Lock()
		c.closed = true
		for id, ch := range c.pending {
			close(ch)
			delete(c.pending, id)
		}
		for sessionID, ch := range c.exits {
			close(ch)
			delete(c.exits, sessionID)
		}
		c.pendingMu.Unlock()
		_ = c.control.Close()
		_ = c.session.Close()
		close(c.done)
	})
	return nil
}

func (c *Client) writeControl(msg ControlMessage) error {
	c.ctrlWriteMu.Lock()
	defer c.ctrlWriteMu.Unlock()
	return WriteFrame(c.control, msg)
}

func (c *Client) readControlLoop() {
	defer func() { _ = c.Close() }()
	helloReceived := false
	for {
		var msg ControlMessage
		if err := ReadFrame(c.control, &msg); err != nil {
			if !helloReceived {
				c.hello <- fmt.Errorf("read extension hello: %w", err)
			}
			return
		}
		if !helloReceived {
			if msg.Type != TypeHello {
				c.hello <- fmt.Errorf("extension handshake expected %q, got %q", TypeHello, msg.Type)
				return
			}
			if msg.ProtocolVersion != ProtocolVersion {
				c.hello <- fmt.Errorf("extension protocol version %q is not supported; want %q", msg.ProtocolVersion, ProtocolVersion)
				return
			}
			helloReceived = true
			c.hello <- nil
			continue
		}
		switch msg.Type {
		case TypeRequestReply:
			c.pendingMu.Lock()
			ch, ok := c.pending[msg.ID]
			if ok {
				delete(c.pending, msg.ID)
			}
			c.pendingMu.Unlock()
			if ok {
				ch <- RequestReply{
					Accepted:     msg.Accepted,
					ReplyPayload: msg.ReplyPayload,
					EnvOverrides: msg.EnvOverrides,
				}
			}
		case TypeStreamExit:
			if msg.ExitCode == nil || msg.SessionID == "" {
				continue
			}
			c.pendingMu.Lock()
			ch, ok := c.exits[msg.SessionID]
			if ok {
				delete(c.exits, msg.SessionID)
			}
			c.pendingMu.Unlock()
			if ok {
				ch <- *msg.ExitCode
				close(ch)
			}
		}
	}
}

func (c *Client) acceptLoop() {
	defer func() { _ = c.Close() }()
	for {
		raw, err := c.session.AcceptStream()
		if err != nil {
			return
		}
		go c.handleInboundStream(WrapStream(raw))
	}
}

func (c *Client) handleInboundStream(stream *Stream) {
	var header OpenChannelHeader
	if err := ReadFrame(stream, &header); err != nil {
		_ = stream.Close()
		return
	}
	if header.Kind != StreamKindOpenChannel || header.ChannelType == "" {
		_ = WriteFrame(stream, StreamAck{OK: false, Error: "invalid open_channel header"})
		_ = stream.Close()
		return
	}
	if c.onOpenChannel == nil {
		_ = WriteFrame(stream, StreamAck{OK: false, Error: "open_channel is not supported"})
		_ = stream.Close()
		return
	}
	c.onOpenChannel(header, stream)
}

func (c *Client) mapError(err error) error {
	if err == nil {
		return nil
	}
	select {
	case <-c.done:
		return ErrClientClosed
	default:
	}
	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrClosedPipe) || errors.Is(err, yamux.ErrSessionShutdown) || errors.Is(err, yamux.ErrStreamClosed) {
		return ErrClientClosed
	}
	return err
}
