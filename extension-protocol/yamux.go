package extensionprotocol

import (
	"io"
	"net"
	"sync/atomic"
	"time"

	"github.com/hashicorp/yamux"
)

// YamuxConfig returns the configuration for a yamux session over an exec stream.
func YamuxConfig() *yamux.Config {
	config := yamux.DefaultConfig()
	config.LogOutput = io.Discard
	config.EnableKeepAlive = false
	return config
}

// YamuxStream adapts a yamux stream for separate write-side and local shutdown.
type YamuxStream struct {
	// Stream supplies deadlines and addresses for the adapted connection.
	*yamux.Stream
	closed atomic.Bool
}

// WrapYamuxStream adds CloseWrite and local Close semantics to stream.
func WrapYamuxStream(stream *yamux.Stream) *YamuxStream {
	return &YamuxStream{Stream: stream}
}

// Read reads from the stream until peer EOF or local closure.
func (s *YamuxStream) Read(p []byte) (int, error) {
	if s.closed.Load() {
		return 0, net.ErrClosed
	}
	n, err := s.Stream.Read(p)
	if s.closed.Load() {
		return n, net.ErrClosed
	}
	return n, err
}

// Write writes to the stream until the write side closes.
func (s *YamuxStream) Write(p []byte) (int, error) {
	if s.closed.Load() {
		return 0, net.ErrClosed
	}
	n, err := s.Stream.Write(p)
	if s.closed.Load() {
		return n, net.ErrClosed
	}
	return n, err
}

// CloseWrite sends FIN, leaving the read side open for the peer's remaining data.
func (s *YamuxStream) CloseWrite() error {
	return s.Stream.Close()
}

// Close sends FIN and interrupts local reads and writes waiting on the stream.
// An in-flight transport write remains bounded by the session's write timeout.
func (s *YamuxStream) Close() error {
	s.closed.Store(true)
	_ = s.Stream.SetDeadline(time.Now())
	return s.CloseWrite()
}
