package extension

import (
	"context"
	"fmt"
	"io"
	"sync"

	"github.com/hashicorp/yamux"
)

// ServerHandler processes Gateway-originated extension requests and streams on
// the extension side of a yamux session.
type ServerHandler interface {
	// HandleRequest processes one ext.request control message.
	HandleRequest(ctx context.Context, conn ServerConn, input RequestInput) RequestReply
	// HandleSessionClosed handles one ext.session_closed notification.
	HandleSessionClosed(sessionID string)
	// HandleStream processes one ext.stream (subsystem or custom channel).
	// Implementations must write StreamAck before raw byte I/O.
	HandleStream(ctx context.Context, conn ServerConn, header StreamOpenHeader, stream *Stream)
}

// ServerConn exposes the extension-to-Gateway operations a handler may use on its
// extension session. The gateway owns the concrete implementation.
type ServerConn interface {
	// OpenChannel asks the Gateway to open an outbound SSH channel toward the
	// client. The returned stream carries raw bytes after the Gateway accepts.
	OpenChannel(ctx context.Context, channelType string, extraData []byte) (*Stream, error)
	// SendStreamExit reports the exit status of one subsystem stream.
	SendStreamExit(sessionID string, exitCode int) error
}

// serverConn implements ServerConn over one yamux session.
type serverConn struct {
	session     *yamux.Session
	control     *yamux.Stream
	ctrlWriteMu sync.Mutex
}

var _ ServerConn = (*serverConn)(nil)

// OpenChannel asks the Gateway to open an outbound SSH channel toward the client.
func (c *serverConn) OpenChannel(ctx context.Context, channelType string, extraData []byte) (*Stream, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	raw, err := c.session.OpenStream()
	if err != nil {
		return nil, err
	}
	stream := WrapStream(raw)
	stop := context.AfterFunc(ctx, func() { _ = stream.Close() })
	defer stop()

	if err := WriteFrame(stream, OpenChannelHeader{
		Kind:        StreamKindOpenChannel,
		ChannelType: channelType,
		ExtraData:   extraData,
	}); err != nil {
		_ = stream.Close()
		return nil, err
	}
	var ack StreamAck
	if err := ReadFrame(stream, &ack); err != nil {
		_ = stream.Close()
		return nil, err
	}
	if !ack.OK {
		_ = stream.Close()
		if ack.Error != "" {
			return nil, fmt.Errorf("gateway rejected open_channel %q: %s", channelType, ack.Error)
		}
		return nil, fmt.Errorf("gateway rejected open_channel %q", channelType)
	}
	return stream, nil
}

// SendStreamExit reports the exit status of a subsystem stream on Stream #0.
func (c *serverConn) SendStreamExit(sessionID string, exitCode int) error {
	code := exitCode
	return c.writeControl(ControlMessage{
		Type:      TypeStreamExit,
		SessionID: sessionID,
		ExitCode:  &code,
	})
}

func (c *serverConn) writeControl(msg ControlMessage) error {
	c.ctrlWriteMu.Lock()
	defer c.ctrlWriteMu.Unlock()
	return WriteFrame(c.control, msg)
}

// Serve runs the extension-side yamux server over stdin and stdout until
// ctx is canceled or the peer closes the connection.
func Serve(ctx context.Context, stdin io.ReadCloser, stdout io.WriteCloser, handler ServerHandler) error {
	conn := newStdioConn(stdin, stdout)
	session, err := yamux.Server(conn, yamuxConfig())
	if err != nil {
		_ = conn.Close()
		return fmt.Errorf("create extension yamux server: %w", err)
	}
	stop := context.AfterFunc(ctx, func() { _ = session.Close() })
	defer stop()
	defer func() { _ = session.Close() }()

	control, err := session.AcceptStream()
	if err != nil {
		if ctx.Err() != nil {
			return nil
		}
		return fmt.Errorf("accept extension control stream: %w", err)
	}
	server := &serverConn{session: session, control: control}
	if err := server.writeControl(ControlMessage{
		Type:            TypeHello,
		ProtocolVersion: ProtocolVersion,
	}); err != nil {
		return fmt.Errorf("write extension hello: %w", err)
	}

	var wg sync.WaitGroup
	wg.Go(func() {
		defer func() { _ = session.Close() }()
		for {
			var msg ControlMessage
			if err := ReadFrame(control, &msg); err != nil {
				return
			}
			switch msg.Type {
			case TypeRequest:
				reply := handler.HandleRequest(ctx, server, RequestInput{
					Scope:       msg.Scope,
					SessionID:   msg.SessionID,
					RequestType: msg.RequestType,
					WantReply:   msg.WantReply,
					Payload:     msg.Payload,
				})
				_ = server.writeControl(ControlMessage{
					ID:           msg.ID,
					Type:         TypeRequestReply,
					Accepted:     reply.Accepted,
					ReplyPayload: reply.ReplyPayload,
					EnvOverrides: reply.EnvOverrides,
				})
			case TypeSessionClosed:
				handler.HandleSessionClosed(msg.SessionID)
			}
		}
	})

	for {
		raw, err := session.AcceptStream()
		if err != nil {
			break
		}
		stream := WrapStream(raw)
		wg.Go(func() {
			defer func() { _ = stream.Close() }()
			var header StreamOpenHeader
			if err := ReadFrame(stream, &header); err != nil {
				return
			}
			handler.HandleStream(ctx, server, header, stream)
		})
	}
	wg.Wait()
	return nil
}
