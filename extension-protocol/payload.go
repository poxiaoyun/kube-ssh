package extensionprotocol

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
)

const payloadLimit = 16 << 10

// ReadPayload reads a two-byte big-endian length followed by up to 16 KiB of data.
func ReadPayload(r io.Reader) ([]byte, error) {
	var header [2]byte
	if _, err := io.ReadFull(r, header[:]); err != nil {
		return nil, err
	}
	size := binary.BigEndian.Uint16(header[:])
	if size > payloadLimit {
		return nil, fmt.Errorf("payload exceeds %d bytes", payloadLimit)
	}
	p := make([]byte, size)
	if _, err := io.ReadFull(r, p); err != nil {
		return nil, err
	}
	return p, nil
}

// WritePayload writes a length-prefixed payload of at most 16 KiB.
func WritePayload(w io.Writer, p []byte) error {
	return writePayload(w, nil, p)
}

// ReadReply reads a status byte and a payload, returning a failure payload as an error.
func ReadReply(r io.Reader) ([]byte, error) {
	var status [1]byte
	if _, err := io.ReadFull(r, status[:]); err != nil {
		return nil, err
	}
	switch status[0] {
	case 0:
		return ReadPayload(r)
	case 1:
		p, err := ReadPayload(r)
		if err != nil {
			return nil, err
		}
		return nil, errors.New(string(p))
	default:
		return nil, fmt.Errorf("invalid reply status %d", status[0])
	}
}

// WriteReply writes status 0 and p on success, or status 1 and the error text
// truncated to 16 KiB on failure. It returns any error writing the reply.
func WriteReply(w io.Writer, p []byte, err error) error {
	if err != nil {
		message := err.Error()
		return writePayload(w, []byte{1}, []byte(message[:min(len(message), payloadLimit)]))
	}
	return writePayload(w, []byte{0}, p)
}

func writePayload(w io.Writer, prefix, p []byte) error {
	if len(p) > payloadLimit {
		return fmt.Errorf("payload exceeds %d bytes", payloadLimit)
	}
	frame := make([]byte, len(prefix)+2+len(p))
	n := copy(frame, prefix)
	binary.BigEndian.PutUint16(frame[n:], uint16(len(p)))
	copy(frame[n+2:], p)
	_, err := w.Write(frame)
	return err
}
