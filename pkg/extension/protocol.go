// Package extension implements the container-side SSH extension protocol,
// extension root resolution, and Gateway security guardrails.
package extension

import (
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/hashicorp/yamux"
)

// Extension entry kinds corresponding to subdirectories under each extension root.
const (
	KindRequests   = "requests"
	KindSubsystems = "subsystems"
	KindChannels   = "channels"
)

// ProtocolVersion identifies the wire contract spoken on the yamux control
// stream. Both sides exchange it in the ext.hello handshake.
const ProtocolVersion = "v1"

// Request scopes carried on ext.request control messages.
const (
	ScopeSession = "session"
	ScopeGlobal  = "global"
)

// Control message types sent on yamux Stream #0.
const (
	TypeHello         = "ext.hello"
	TypeRequest       = "ext.request"
	TypeRequestReply  = "ext.request_reply"
	TypeSessionClosed = "ext.session_closed"
	TypeStreamExit    = "ext.stream_exit"
)

// Data stream header kinds sent as the first frame of yamux Stream #1..N.
const (
	StreamKindSubsystem   = "subsystem"
	StreamKindChannel     = "channel"
	StreamKindOpenChannel = "open_channel"
)

// MaxFrameBytes bounds the JSON body size of any control or stream handshake frame.
const MaxFrameBytes = 1 << 20

// ErrClientClosed indicates that the extension yamux session has closed.
var ErrClientClosed = errors.New("extension session closed")

// ControlMessage is the JSON wire envelope carried on the control stream.
type ControlMessage struct {
	ID              uint64            `json:"id,omitempty"`
	Type            string            `json:"type"`
	ProtocolVersion string            `json:"protocolVersion,omitempty"`
	Scope           string            `json:"scope,omitempty"`
	SessionID       string            `json:"sessionId,omitempty"`
	RequestType     string            `json:"requestType,omitempty"`
	WantReply       bool              `json:"wantReply,omitempty"`
	Payload         []byte            `json:"payload,omitempty"`
	Accepted        bool              `json:"accepted,omitempty"`
	ReplyPayload    []byte            `json:"replyPayload,omitempty"`
	EnvOverrides    map[string]string `json:"envOverrides,omitempty"`
	ExitCode        *int              `json:"exitCode,omitempty"`
}

// StreamOpenHeader is the first JSON frame written by the Gateway when opening
// a subsystem or inbound custom channel data stream to an extension.
type StreamOpenHeader struct {
	Kind      string `json:"kind"`
	Name      string `json:"name"`
	SessionID string `json:"sessionId,omitempty"`
	ExtraData []byte `json:"extraData,omitempty"`
}

// OpenChannelHeader is the first JSON frame written by an extension when
// requesting an outbound SSH channel toward the client.
type OpenChannelHeader struct {
	Kind        string `json:"kind"`
	ChannelType string `json:"channelType"`
	ExtraData   []byte `json:"extraData,omitempty"`
}

// StreamAck is the single JSON acknowledgement frame exchanged before a data
// stream switches to unframed raw byte passthrough.
type StreamAck struct {
	OK    bool   `json:"ok"`
	Error string `json:"error,omitempty"`
}

// WriteFrame writes one 4-byte big-endian length-prefixed JSON frame.
func WriteFrame(w io.Writer, value any) error {
	data, err := json.Marshal(value)
	if err != nil {
		return fmt.Errorf("marshal extension frame: %w", err)
	}
	if len(data) == 0 || len(data) > MaxFrameBytes {
		return fmt.Errorf("extension frame size %d out of bounds (1..%d)", len(data), MaxFrameBytes)
	}
	var prefix [4]byte
	binary.BigEndian.PutUint32(prefix[:], uint32(len(data)))
	if _, err := w.Write(prefix[:]); err != nil {
		return err
	}
	_, err = w.Write(data)
	return err
}

// ReadFrame reads one 4-byte big-endian length-prefixed JSON frame into out.
func ReadFrame(r io.Reader, out any) error {
	var prefix [4]byte
	if _, err := io.ReadFull(r, prefix[:]); err != nil {
		return err
	}
	size := binary.BigEndian.Uint32(prefix[:])
	if size == 0 || size > MaxFrameBytes {
		return fmt.Errorf("extension frame size %d out of bounds (1..%d)", size, MaxFrameBytes)
	}
	buf := make([]byte, size)
	if _, err := io.ReadFull(r, buf); err != nil {
		return err
	}
	if err := json.Unmarshal(buf, out); err != nil {
		return fmt.Errorf("decode extension frame: %w", err)
	}
	return nil
}

// Stream adapts a yamux.Stream to half-close semantics where CloseWrite sends
// FIN while keeping Read active, and Close aborts both read and write sides.
type Stream struct {
	stream *yamux.Stream
	closed atomic.Bool
}

// WrapStream wraps a yamux.Stream with half-close support.
func WrapStream(stream *yamux.Stream) *Stream {
	return &Stream{stream: stream}
}

// Read reads from the underlying yamux stream.
func (s *Stream) Read(p []byte) (int, error) {
	n, err := s.stream.Read(p)
	if err != nil && s.closed.Load() && errors.Is(err, yamux.ErrTimeout) {
		return n, io.EOF
	}
	return n, err
}

// Write writes to the underlying yamux stream.
func (s *Stream) Write(p []byte) (int, error) {
	return s.stream.Write(p)
}

// CloseWrite sends FIN on the yamux stream while allowing remaining reads to drain.
func (s *Stream) CloseWrite() error {
	return s.stream.Close()
}

// Close aborts any pending read and closes the yamux stream.
func (s *Stream) Close() error {
	s.closed.Store(true)
	_ = s.stream.SetReadDeadline(time.Now())
	return s.stream.Close()
}

func yamuxConfig() *yamux.Config {
	cfg := yamux.DefaultConfig()
	cfg.LogOutput = io.Discard
	cfg.EnableKeepAlive = false
	return cfg
}

type stdioConn struct {
	reader    io.ReadCloser
	writer    io.WriteCloser
	closeOnce sync.Once
	closeErr  error
}

func newStdioConn(reader io.ReadCloser, writer io.WriteCloser) *stdioConn {
	return &stdioConn{reader: reader, writer: writer}
}

func (c *stdioConn) Read(p []byte) (int, error) {
	return c.reader.Read(p)
}

func (c *stdioConn) Write(p []byte) (int, error) {
	return c.writer.Write(p)
}

func (c *stdioConn) Close() error {
	c.closeOnce.Do(func() {
		c.closeErr = errors.Join(c.reader.Close(), c.writer.Close())
	})
	return c.closeErr
}

func (*stdioConn) LocalAddr() net.Addr              { return stdioAddr("stdio-local") }
func (*stdioConn) RemoteAddr() net.Addr             { return stdioAddr("stdio-remote") }
func (*stdioConn) SetDeadline(time.Time) error      { return nil }
func (*stdioConn) SetReadDeadline(time.Time) error  { return nil }
func (*stdioConn) SetWriteDeadline(time.Time) error { return nil }

type stdioAddr string

func (a stdioAddr) Network() string { return "stdio" }
func (a stdioAddr) String() string  { return string(a) }
