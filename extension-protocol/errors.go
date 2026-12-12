package extensionprotocol

import (
	"errors"
	"fmt"
)

// errMalformed reports a frame, field, or message that violates the wire
// contract.
var errMalformed = errors.New("malformed extension message")

// ErrClientClosed indicates that the extension yamux session has closed.
var ErrClientClosed = errors.New("extension session closed")

// Error is a protocol rejection with a stable status code.
type Error struct {
	// Code is the stable protocol status code.
	Code ErrorCode
	// Message is diagnostic text for logs.
	Message string
}

// Error returns the status code and diagnostic message.
func (e *Error) Error() string {
	if e.Message == "" {
		return e.Code.String()
	}
	return fmt.Sprintf("%s: %s", e.Code, e.Message)
}

// ErrorCodeOf returns the rejection code carried by err.
func ErrorCodeOf(err error) ErrorCode {
	var protocolError *Error
	if errors.As(err, &protocolError) {
		return protocolError.Code
	}
	return ErrorInternal
}
