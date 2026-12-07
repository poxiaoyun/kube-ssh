// Package x11 owns X11 forwarding primitives: request validation, Xauthority
// encoding, display listener lifecycle, and the transport-neutral stream and
// forward interfaces used by SSH and helper adapters.
package x11

import (
	"context"
	"errors"
	"io"
)

var (
	// ErrStopped indicates that the listener has stopped accepting new
	// connections. Active streams remain valid.
	ErrStopped = errors.New("x11 forwarding stopped")
	// ErrNoDisplay indicates that no loopback display port is available.
	ErrNoDisplay = errors.New("no X11 display available")
	// ErrConnectionLimit indicates that one forward reached its concurrent
	// stream limit. The rejected connection has been closed.
	ErrConnectionLimit = errors.New("X11 connection limit reached")
)

// Stream is one bidirectional X11 byte stream with half-close support.
type Stream interface {
	io.ReadWriteCloser
	CloseWrite() error
}

// Origin identifies the container-side X11 client connection.
type Origin struct {
	Host string
	Port uint32
}

// Forward is one session-scoped X11 display. Accept returns X11 client
// connections from the target container. StopAccepting closes the listener and
// removes Xauthority while leaving active streams alive. Close releases the
// listener, active streams, and any transport resources owned by the forward.
type Forward interface {
	// Display returns the full DISPLAY value.
	Display() string
	// XauthorityPath returns the path to the display's Xauthority file.
	XauthorityPath() string
	// Accept returns the next application stream and its origin. A
	// single-connection forward stops accepting after delivering one stream.
	Accept(ctx context.Context) (Stream, Origin, error)
	// StopAccepting stops new connections and leaves accepted streams open.
	StopAccepting() error
	// Close releases the display, accepted streams, and owned resources.
	Close() error
}
