package extensionprotocol

import (
	"errors"
	"sync"
)

// Channel is one gateway- or extension-opened data channel.
type Channel struct {
	// ID is the channel identifier assigned by the opener.
	ID uint32
	// Exit receives the extension's channel exit code when the channel reports
	// one. It closes when the extension session closes.
	Exit <-chan int

	stream    *stream
	cleanup   func()
	closeOnce sync.Once
	closeErr  error
}

// Read reads raw channel bytes.
func (c *Channel) Read(p []byte) (int, error) {
	return c.stream.Read(p)
}

// Write writes raw channel bytes.
func (c *Channel) Write(p []byte) (int, error) {
	return c.stream.Write(p)
}

// CloseWrite sends FIN while keeping the read side active.
func (c *Channel) CloseWrite() error {
	return c.stream.CloseWrite()
}

// Close closes the channel stream and releases its exit registration.
func (c *Channel) Close() error {
	c.closeOnce.Do(func() {
		if c.cleanup != nil {
			c.cleanup()
		}
		c.closeErr = c.stream.Close()
	})
	return c.closeErr
}

// IncomingChannel is one channel opened by the peer.
type IncomingChannel struct {
	// ChannelID is the channel identifier assigned by the opener.
	ChannelID uint32
	// ParentChannelID is the authorization channel for a reverse channel. It is
	// zero for a gateway-opened data channel.
	ParentChannelID uint32
	// ChannelType identifies the built-in operation, subsystem, or SSH channel
	// type carried by the channel.
	ChannelType string
	// SessionID identifies the SSH session for a session-scoped channel.
	SessionID string
	// Data carries channel-specific bytes interpreted by the channel type.
	Data []byte

	stream  *stream
	mu      sync.Mutex
	decided bool
}

// Read reads raw channel bytes.
func (c *IncomingChannel) Read(p []byte) (int, error) {
	return c.stream.Read(p)
}

// Write writes raw channel bytes.
func (c *IncomingChannel) Write(p []byte) (int, error) {
	return c.stream.Write(p)
}

// CloseWrite sends FIN while keeping the read side active.
func (c *IncomingChannel) CloseWrite() error {
	return c.stream.CloseWrite()
}

// Close closes the channel stream.
func (c *IncomingChannel) Close() error {
	return c.stream.Close()
}

// Confirm accepts the channel and switches it to raw byte transfer.
func (c *IncomingChannel) Confirm() error {
	if err := c.decide(); err != nil {
		return err
	}
	if err := writeFrame(c.stream, frame{Type: typeChannelOpenConfirm, ChannelID: c.ChannelID}); err != nil {
		_ = c.stream.Close()
		return err
	}
	return nil
}

// Reject rejects the channel with a status code and diagnostic message.
func (c *IncomingChannel) Reject(code ErrorCode, text string) error {
	if err := c.decide(); err != nil {
		return err
	}
	payload, err := encodeChannelOpenFailure(channelOpenFailure{Code: code, Message: text})
	if err != nil {
		return errors.Join(err, c.stream.Close())
	}
	writeErr := writeFrame(c.stream, frame{Type: typeChannelOpenFailure, ChannelID: c.ChannelID, Payload: payload})
	return errors.Join(writeErr, c.stream.Close())
}

// isDecided reports whether the handler accepted or rejected the channel.
func (c *IncomingChannel) isDecided() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.decided
}

func (c *IncomingChannel) decide() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.decided {
		return errors.New("channel is already decided")
	}
	c.decided = true
	return nil
}
