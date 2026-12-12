package extensionprotocol

import (
	"bufio"
	"errors"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/hashicorp/yamux"
)

// stream adapts a yamux.Stream to half-close semantics where CloseWrite sends
// FIN while keeping Read active, and Close aborts both read and write sides.
type stream struct {
	stream *yamux.Stream
	reader *bufio.Reader
	closed atomic.Bool
}

func wrapStream(raw *yamux.Stream) *stream {
	return &stream{stream: raw, reader: bufio.NewReader(raw)}
}

// Read reads from the underlying yamux stream.
func (s *stream) Read(p []byte) (int, error) {
	n, err := s.reader.Read(p)
	if err != nil && s.closed.Load() && errors.Is(err, yamux.ErrTimeout) {
		return n, io.EOF
	}
	return n, err
}

// Write writes to the underlying yamux stream.
func (s *stream) Write(p []byte) (int, error) {
	return s.stream.Write(p)
}

// CloseWrite sends FIN on the yamux stream while allowing remaining reads to drain.
func (s *stream) CloseWrite() error {
	return s.stream.Close()
}

// Close aborts any pending read and closes the yamux stream.
func (s *stream) Close() error {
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

// NewStdioConn adapts separate stdin and stdout streams to one duplex
// connection. The returned connection closes both streams.
func NewStdioConn(stdin io.ReadCloser, stdout io.WriteCloser) io.ReadWriteCloser {
	return &stdioConn{reader: stdin, writer: stdout}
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
