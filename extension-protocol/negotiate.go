package extensionprotocol

import (
	"encoding/json"
	"fmt"
	"io"
)

const (
	// Version is the external entry stream-mode handshake version.
	Version = "v4alpha1"

	// ModeStdio carries the operation directly over exec stdio.
	ModeStdio = "stdio"
	// ModeYamux carries the operation over one yamux session.
	ModeYamux = "yamux"
)

// Hello identifies one external entry before stream mode selection.
type Hello struct {
	Protocol string `json:"protocol"`
	Kind     string `json:"kind"`
	Name     string `json:"name"`
}

// Mode selects how an external entry exchanges its streams.
type Mode struct {
	Stream string `json:"stream"`
}

// Initiate writes hello and reads the external entry's selected mode.
func Initiate(rw io.ReadWriter, hello Hello) (string, error) {
	payload, err := json.Marshal(hello)
	if err != nil {
		return "", err
	}
	if err := WritePayload(rw, payload); err != nil {
		return "", err
	}
	return ReadMode(rw)
}

// Accept reads the gateway hello, asks choose for a mode, and writes that mode.
func Accept(rw io.ReadWriter, choose func(Hello) (string, error)) (Hello, string, error) {
	payload, err := ReadPayload(rw)
	if err != nil {
		return Hello{}, "", err
	}
	var hello Hello
	if err := json.Unmarshal(payload, &hello); err != nil {
		return Hello{}, "", fmt.Errorf("decode extension hello: %w", err)
	}
	mode, err := choose(hello)
	if err != nil {
		_ = WriteReply(rw, nil, err)
		return Hello{}, "", err
	}
	if err := WriteMode(rw, mode); err != nil {
		_ = WriteReply(rw, nil, err)
		return Hello{}, "", err
	}
	return hello, mode, nil
}

// ReadMode reads and validates one mode reply.
func ReadMode(r io.Reader) (string, error) {
	payload, err := ReadReply(r)
	if err != nil {
		return "", err
	}
	var mode Mode
	if err := json.Unmarshal(payload, &mode); err != nil {
		return "", fmt.Errorf("decode extension mode: %w", err)
	}
	if err := mode.validate(); err != nil {
		return "", err
	}
	return mode.Stream, nil
}

// WriteMode writes one mode reply.
func WriteMode(w io.Writer, mode string) error {
	value := Mode{Stream: mode}
	if err := value.validate(); err != nil {
		return err
	}
	payload, err := json.Marshal(value)
	if err != nil {
		return err
	}
	return WriteReply(w, payload, nil)
}

func (m Mode) validate() error {
	switch m.Stream {
	case ModeStdio, ModeYamux:
		return nil
	default:
		return fmt.Errorf("unsupported extension stream mode %q", m.Stream)
	}
}
