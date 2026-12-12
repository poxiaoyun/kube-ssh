package extensionprotocol

import (
	"context"
	"fmt"
	"io"
	"sync"
	"sync/atomic"

	"github.com/hashicorp/yamux"
)

// ServerHandler processes Gateway-originated requests and channels on the
// extension side of a yamux session.
type ServerHandler interface {
	// HandleRequest processes one channel request control frame.
	HandleRequest(ctx context.Context, conn ServerConn, input RequestInput) RequestReply
	// HandleSessionClosed handles one session close notification.
	HandleSessionClosed(sessionID string)
	// HandleChannelOpen processes one gateway-opened data channel. The handler
	// must call Confirm or Reject on the channel before using it. The server
	// closes the channel when the handler returns.
	HandleChannelOpen(ctx context.Context, conn ServerConn, channel *IncomingChannel)
}

// ServerConn exposes the extension-to-Gateway operations available to a handler.
type ServerConn interface {
	// OpenChannel asks the Gateway to open a reverse channel under the
	// authorization channel parentChannelID.
	OpenChannel(ctx context.Context, parentChannelID uint32, channelType string, data []byte) (*Channel, error)
	// SendChannelExit reports the exit status of one data channel.
	SendChannelExit(channelID uint32, exitCode int) error
}

type serverConn struct {
	session *yamux.Session
	control *stream

	ctrlWriteMu sync.Mutex

	nextChannelID atomic.Uint64
}

var _ ServerConn = (*serverConn)(nil)

// OpenChannel asks the Gateway to open a reverse channel toward the SSH client.
func (c *serverConn) OpenChannel(ctx context.Context, parentChannelID uint32, channelType string, data []byte) (*Channel, error) {
	channelID := c.allocateChannelID()
	raw, err := c.session.OpenStream()
	if err != nil {
		return nil, err
	}
	stream := wrapStream(raw)
	stop := context.AfterFunc(ctx, func() { _ = stream.Close() })
	defer stop()

	payload, err := encodeChannelOpen(channelOpen{
		ChannelType:     channelType,
		ParentChannelID: parentChannelID,
		Data:            data,
	})
	if err != nil {
		_ = stream.Close()
		return nil, err
	}
	if err := writeFrame(stream, frame{
		Type:      typeChannelOpen,
		ChannelID: channelID,
		Payload:   payload,
	}); err != nil {
		_ = stream.Close()
		return nil, err
	}
	response, err := readFrame(stream.reader)
	if err != nil {
		_ = stream.Close()
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, err
	}
	switch response.Type {
	case typeChannelOpenConfirm:
		return &Channel{ID: channelID, stream: stream}, nil
	case typeChannelOpenFailure:
		failure, decodeErr := decodeChannelOpenFailure(response.Payload)
		_ = stream.Close()
		if decodeErr != nil {
			return nil, decodeErr
		}
		return nil, &Error{Code: failure.Code, Message: failure.Message}
	default:
		_ = stream.Close()
		return nil, fmt.Errorf("%w: unexpected channel response type 0x%02X", errMalformed, response.Type)
	}
}

// SendChannelExit reports the exit status of one data channel.
func (c *serverConn) SendChannelExit(channelID uint32, exitCode int) error {
	payload, err := encodeChannelExit(channelExit{ExitCode: uint32(exitCode)})
	if err != nil {
		return err
	}
	return c.writeControl(frame{Type: typeChannelExit, ChannelID: channelID, Payload: payload})
}

func (c *serverConn) allocateChannelID() uint32 {
	return uint32(c.nextChannelID.Add(2) - 2)
}

func (c *serverConn) writeControl(f frame) error {
	c.ctrlWriteMu.Lock()
	defer c.ctrlWriteMu.Unlock()
	return writeFrame(c.control, f)
}

func handleControlFrame(ctx context.Context, server *serverConn, handler ServerHandler, f frame) error {
	switch f.Type {
	case typeChannelRequest:
		request, err := decodeChannelRequest(f.Payload)
		if err != nil {
			return err
		}
		reply := handler.HandleRequest(ctx, server, RequestInput{
			ChannelID:   f.ChannelID,
			SessionID:   request.SessionID,
			RequestType: request.RequestType,
			Payload:     request.Payload,
		})
		if reply.Accepted {
			payload, err := encodeChannelSuccess(channelSuccess{
				RequestID: request.RequestID,
				Payload:   reply.ReplyPayload,
				Env:       reply.EnvOverrides,
			})
			if err != nil {
				return err
			}
			return server.writeControl(frame{Type: typeChannelSuccess, ChannelID: f.ChannelID, Payload: payload})
		}
		payload, err := encodeChannelFailure(channelFailure{
			RequestID: request.RequestID,
			Code:      ErrorPermissionDenied,
			Message:   "request rejected",
		})
		if err != nil {
			return err
		}
		return server.writeControl(frame{Type: typeChannelFailure, ChannelID: f.ChannelID, Payload: payload})
	case typeSessionClose:
		closeEvent, err := decodeSessionClose(f.Payload)
		if err != nil {
			return err
		}
		handler.HandleSessionClosed(closeEvent.SessionID)
		return nil
	default:
		return errMalformed
	}
}

// Serve runs the extension-side yamux server over conn until ctx is canceled or
// the peer closes the connection. It takes ownership of conn.
func Serve(ctx context.Context, conn io.ReadWriteCloser, handler ServerHandler) error {
	session, err := yamux.Server(conn, yamuxConfig())
	if err != nil {
		_ = conn.Close()
		return fmt.Errorf("create extension yamux server: %w", err)
	}
	stop := context.AfterFunc(ctx, func() { _ = session.Close() })
	defer stop()
	defer func() { _ = session.Close() }()

	rawControl, err := session.AcceptStream()
	if err != nil {
		if ctx.Err() != nil {
			return nil
		}
		return fmt.Errorf("accept extension control stream: %w", err)
	}
	control := wrapStream(rawControl)
	server := &serverConn{session: session, control: control}
	server.nextChannelID.Store(2)

	var wg sync.WaitGroup
	wg.Go(func() {
		defer func() { _ = session.Close() }()
		for {
			f, err := readFrame(control.reader)
			if err != nil {
				return
			}
			err = handleControlFrame(ctx, server, handler, f)
			f.release()
			if err != nil {
				return
			}
		}
	})

	for {
		raw, err := session.AcceptStream()
		if err != nil {
			break
		}
		stream := wrapStream(raw)
		wg.Go(func() {
			defer func() { _ = stream.Close() }()
			response, err := readFrame(stream.reader)
			if err != nil {
				return
			}
			defer response.release()
			if response.Type != typeChannelOpen {
				return
			}
			if response.ChannelID == 0 || response.ChannelID%2 == 0 {
				if err := writeChannelFailure(stream, response.ChannelID, ErrorInvalidArgument, "data channel id must be odd"); err != nil {
					return
				}
				return
			}
			open, err := decodeChannelOpen(response.Payload)
			if err != nil || open.ParentChannelID != 0 {
				if err := writeChannelFailure(stream, response.ChannelID, ErrorInvalidArgument, "invalid data channel"); err != nil {
					return
				}
				return
			}
			channel := &IncomingChannel{
				ChannelID:   response.ChannelID,
				ChannelType: open.ChannelType,
				SessionID:   open.SessionID,
				Data:        open.Data,
				stream:      stream,
			}
			handler.HandleChannelOpen(ctx, server, channel)
			if !channel.isDecided() {
				if err := channel.Reject(ErrorInternal, "channel was not handled"); err != nil {
					return
				}
			}
		})
	}
	wg.Wait()
	return nil
}
