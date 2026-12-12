package extensionprotocol

import "context"

// RequestInput describes one channel request from Gateway to extension.
type RequestInput struct {
	// ChannelID is the authorization channel allocated by the Gateway.
	ChannelID uint32
	// SessionID is the SSH session for a session-scoped request. It is empty
	// for a global request.
	SessionID string
	// RequestType is the SSH request name.
	RequestType string
	// Payload is the raw SSH request payload.
	Payload []byte
}

// RequestReply carries the extension response to one channel request.
type RequestReply struct {
	// Accepted reports whether the extension accepted the request.
	Accepted bool
	// ReplyPayload is the raw SSH reply payload.
	ReplyPayload []byte
	// EnvOverrides contains environment values to apply to the SSH session.
	EnvOverrides map[string]string
}

// ChannelOpenRequest describes one gateway-opened data channel.
type ChannelOpenRequest struct {
	// ChannelType identifies the built-in operation, subsystem, or SSH channel
	// type carried by the channel.
	ChannelType string
	// SessionID identifies the SSH session for a session-scoped channel.
	SessionID string
	// Data carries channel-specific bytes interpreted by the channel type.
	Data []byte
}

// OpenChannelHandler handles one extension-initiated reverse channel. The
// callback owns the channel and must call Confirm or Reject. ctx is canceled
// when the client session closes.
type OpenChannelHandler func(ctx context.Context, channel *IncomingChannel)
