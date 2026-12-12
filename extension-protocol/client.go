package extensionprotocol

import (
	"context"
	"errors"
	"fmt"
	"io"
	"sync"
	"sync/atomic"

	"github.com/hashicorp/yamux"
)

type requestOutcome struct {
	reply RequestReply
	err   error
}

// Client is the Gateway side of one yamux extension session.
type Client struct {
	session       *yamux.Session
	control       *stream
	onOpenChannel OpenChannelHandler

	ctx         context.Context
	cancel      context.CancelFunc
	ctrlWriteMu sync.Mutex
	nextID      atomic.Uint64

	nextChannelID atomic.Uint64

	pendingMu sync.Mutex
	pending   map[uint64]chan requestOutcome
	exits     map[uint32]chan int
	closed    bool

	done      chan struct{}
	closeOnce sync.Once
}

// NewClient starts a Gateway-side extension client over conn, opens stream #0
// as the control stream, and starts accepting reverse channels. It takes
// ownership of conn.
func NewClient(ctx context.Context, conn io.ReadWriteCloser, onOpenChannel OpenChannelHandler) (*Client, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	session, err := yamux.Client(conn, yamuxConfig())
	if err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("create extension yamux client: %w", err)
	}
	rawControl, err := session.OpenStream()
	if err != nil {
		_ = session.Close()
		return nil, fmt.Errorf("open extension control stream: %w", err)
	}
	control := wrapStream(rawControl)
	clientCtx, cancel := context.WithCancel(context.WithoutCancel(ctx))
	client := &Client{
		ctx:           clientCtx,
		cancel:        cancel,
		session:       session,
		control:       control,
		onOpenChannel: onOpenChannel,
		pending:       make(map[uint64]chan requestOutcome),
		exits:         make(map[uint32]chan int),
		done:          make(chan struct{}),
	}
	client.nextChannelID.Store(1)
	go client.readControlLoop()
	go client.acceptLoop()
	return client, nil
}

// Request sends one channel request on the control stream and waits for its
// response.
func (c *Client) Request(ctx context.Context, input RequestInput) (RequestReply, error) {
	id := c.nextID.Add(1)
	replyCh := make(chan requestOutcome, 1)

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

	payload, err := encodeChannelRequest(channelRequest{
		RequestID:   id,
		RequestType: input.RequestType,
		SessionID:   input.SessionID,
		Payload:     input.Payload,
	})
	if err != nil {
		return RequestReply{}, err
	}
	if err := c.writeControl(frame{
		Type:      typeChannelRequest,
		ChannelID: input.ChannelID,
		Payload:   payload,
	}); err != nil {
		return RequestReply{}, c.mapError(err)
	}

	select {
	case outcome := <-replyCh:
		return outcome.reply, outcome.err
	case <-c.done:
		return RequestReply{}, ErrClientClosed
	case <-ctx.Done():
		return RequestReply{}, ctx.Err()
	}
}

// NotifySessionClosed sends a one-way session close event.
func (c *Client) NotifySessionClosed(sessionID string) error {
	if sessionID == "" {
		return nil
	}
	payload, err := encodeSessionClose(sessionClose{SessionID: sessionID})
	if err != nil {
		return err
	}
	return c.mapError(c.writeControl(frame{Type: typeSessionClose, Payload: payload}))
}

// AllocateChannelID reserves one odd channel ID for an authorization context.
// Request and OpenChannel use the same allocator, so their IDs cannot collide.
func (c *Client) AllocateChannelID() uint32 {
	return c.allocateChannelID()
}

// OpenChannel opens a new data channel and waits for the extension to confirm the
// channel. The returned channel carries raw bytes and its exit status.
func (c *Client) OpenChannel(ctx context.Context, request ChannelOpenRequest) (*Channel, error) {
	channelID := c.allocateChannelID()
	exitCh := make(chan int, 1)
	c.pendingMu.Lock()
	if c.closed {
		c.pendingMu.Unlock()
		return nil, ErrClientClosed
	}
	c.exits[channelID] = exitCh
	c.pendingMu.Unlock()
	cleanup := func() {
		c.pendingMu.Lock()
		if current, ok := c.exits[channelID]; ok && current == exitCh {
			delete(c.exits, channelID)
		}
		c.pendingMu.Unlock()
	}

	raw, err := c.session.OpenStream()
	if err != nil {
		cleanup()
		return nil, c.mapError(err)
	}
	stream := wrapStream(raw)
	stop := context.AfterFunc(ctx, func() { _ = stream.Close() })
	defer stop()

	payload, err := encodeChannelOpen(channelOpen{
		ChannelType: request.ChannelType,
		SessionID:   request.SessionID,
		Data:        request.Data,
	})
	if err != nil {
		_ = stream.Close()
		cleanup()
		return nil, err
	}
	if err := writeFrame(stream, frame{
		Type:      typeChannelOpen,
		ChannelID: channelID,
		Payload:   payload,
	}); err != nil {
		_ = stream.Close()
		cleanup()
		return nil, c.mapError(err)
	}
	response, err := readFrame(stream.reader)
	if err != nil {
		_ = stream.Close()
		cleanup()
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, c.mapError(err)
	}
	defer response.release()
	switch response.Type {
	case typeChannelOpenConfirm:
		return &Channel{ID: channelID, Exit: exitCh, stream: stream, cleanup: cleanup}, nil
	case typeChannelOpenFailure:
		failure, decodeErr := decodeChannelOpenFailure(response.Payload)
		_ = stream.Close()
		cleanup()
		if decodeErr != nil {
			return nil, decodeErr
		}
		return nil, &Error{Code: failure.Code, Message: failure.Message}
	default:
		_ = stream.Close()
		cleanup()
		return nil, fmt.Errorf("%w: unexpected channel response type 0x%02X", errMalformed, response.Type)
	}
}

// Close closes the yamux session and unblocks any pending requests. It is idempotent.
func (c *Client) Close() error {
	c.closeOnce.Do(func() {
		c.cancel()
		c.pendingMu.Lock()
		c.closed = true
		for id, ch := range c.pending {
			ch <- requestOutcome{err: ErrClientClosed}
			delete(c.pending, id)
		}
		for channelID, ch := range c.exits {
			close(ch)
			delete(c.exits, channelID)
		}
		c.pendingMu.Unlock()
		_ = c.control.Close()
		_ = c.session.Close()
		close(c.done)
	})
	return nil
}

func (c *Client) allocateChannelID() uint32 {
	return uint32(c.nextChannelID.Add(2) - 2)
}

func (c *Client) writeControl(f frame) error {
	c.ctrlWriteMu.Lock()
	defer c.ctrlWriteMu.Unlock()
	return writeFrame(c.control, f)
}

func (c *Client) readControlLoop() {
	defer func() { _ = c.Close() }()
	for {
		f, err := readFrame(c.control.reader)
		if err != nil {
			return
		}
		err = c.handleControlFrame(f)
		f.release()
		if err != nil {
			return
		}
	}
}

func (c *Client) handleControlFrame(f frame) error {
	switch f.Type {
	case typeChannelSuccess:
		success, err := decodeChannelSuccess(f.Payload)
		if err != nil {
			return err
		}
		c.completeRequest(success.RequestID, requestOutcome{reply: RequestReply{
			Accepted:     true,
			ReplyPayload: success.Payload,
			EnvOverrides: success.Env,
		}})
	case typeChannelFailure:
		failure, err := decodeChannelFailure(f.Payload)
		if err != nil {
			return err
		}
		c.completeRequest(failure.RequestID, requestOutcome{err: &Error{Code: failure.Code, Message: failure.Message}})
	case typeChannelExit:
		exit, err := decodeChannelExit(f.Payload)
		if err != nil {
			return err
		}
		c.completeExit(f.ChannelID, int(exit.ExitCode))
	default:
		return errMalformed
	}
	return nil
}

func (c *Client) completeRequest(id uint64, outcome requestOutcome) {
	c.pendingMu.Lock()
	ch, ok := c.pending[id]
	if ok {
		delete(c.pending, id)
	}
	c.pendingMu.Unlock()
	if ok {
		ch <- outcome
	}
}

func (c *Client) completeExit(channelID uint32, exitCode int) {
	c.pendingMu.Lock()
	ch, ok := c.exits[channelID]
	if ok {
		delete(c.exits, channelID)
	}
	c.pendingMu.Unlock()
	if ok {
		ch <- exitCode
		close(ch)
	}
}

func (c *Client) acceptLoop() {
	defer func() { _ = c.Close() }()
	for {
		raw, err := c.session.AcceptStream()
		if err != nil {
			return
		}
		go c.handleInboundStream(wrapStream(raw))
	}
}

func (c *Client) handleInboundStream(stream *stream) {
	response, err := readFrame(stream.reader)
	if err != nil {
		_ = stream.Close()
		return
	}
	defer response.release()
	if response.Type != typeChannelOpen {
		_ = stream.Close()
		return
	}
	if response.ChannelID == 0 || response.ChannelID%2 != 0 {
		if err := writeChannelFailure(stream, response.ChannelID, ErrorInvalidArgument, "reverse channel id must be even"); err != nil {
			return
		}
		return
	}
	open, err := decodeChannelOpen(response.Payload)
	if err != nil || open.ParentChannelID == 0 {
		if err := writeChannelFailure(stream, response.ChannelID, ErrorInvalidArgument, "invalid reverse channel"); err != nil {
			return
		}
		return
	}
	channel := &IncomingChannel{
		ChannelID:       response.ChannelID,
		ParentChannelID: open.ParentChannelID,
		ChannelType:     open.ChannelType,
		SessionID:       open.SessionID,
		Data:            open.Data,
		stream:          stream,
	}
	if c.onOpenChannel == nil {
		if err := channel.Reject(ErrorUnavailable, "reverse channels are not supported"); err != nil {
			return
		}
		return
	}
	c.onOpenChannel(c.ctx, channel)
	if !channel.isDecided() {
		if err := channel.Reject(ErrorInternal, "reverse channel was not handled"); err != nil {
			return
		}
	}
}

func writeChannelFailure(stream *stream, channelID uint32, code ErrorCode, text string) error {
	payload, err := encodeChannelOpenFailure(channelOpenFailure{Code: code, Message: text})
	if err != nil {
		return errors.Join(err, stream.Close())
	}
	writeErr := writeFrame(stream, frame{Type: typeChannelOpenFailure, ChannelID: channelID, Payload: payload})
	return errors.Join(writeErr, stream.Close())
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
