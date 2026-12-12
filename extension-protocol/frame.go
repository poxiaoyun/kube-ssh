// Package extensionprotocol implements the binary wire contract and client/
// server for container extensions.
package extensionprotocol

import (
	"bufio"
	"encoding/binary"
	"fmt"
	"io"
)

// frameType identifies one extension protocol frame type.
type frameType uint8

// frame types defined by the extension protocol.
const (
	typeChannelOpen        frameType = 0x01
	typeChannelOpenConfirm frameType = 0x02
	typeChannelOpenFailure frameType = 0x03
	typeChannelRequest     frameType = 0x04
	typeChannelSuccess     frameType = 0x05
	typeChannelFailure     frameType = 0x06
	typeChannelExit        frameType = 0x07
	typeSessionClose       frameType = 0x08
)

// maxFramePayload is the largest control or channel header payload in one
// frame. Bulk data is carried by yamux, not by extension frames.
const maxFramePayload = 16 << 10

// maxChannelID is the largest valid nonzero channel identifier.
const maxChannelID = 1<<31 - 1

var frameBuffers = newBufferPool(512)

// frame is one extension protocol frame.
type frame struct {
	Type      frameType
	Flags     uint8
	ChannelID uint32
	Payload   []byte
}

func (f frame) release() {
	if f.Payload != nil {
		frameBuffers.Put(f.Payload)
	}
}

// readFrame reads one frame from r. The payload comes from the frame buffer
// pool and must be released by the caller.
func readFrame(r *bufio.Reader) (frame, error) {
	var prefix [2]byte
	if _, err := io.ReadFull(r, prefix[:]); err != nil {
		return frame{}, err
	}
	channelID, err := binary.ReadUvarint(r)
	if err != nil {
		return frame{}, fmt.Errorf("%w: read channel id: %v", errMalformed, err)
	}
	if channelID > maxChannelID {
		return frame{}, fmt.Errorf("%w: channel id %d exceeds %d", errMalformed, channelID, maxChannelID)
	}
	length, err := binary.ReadUvarint(r)
	if err != nil {
		return frame{}, fmt.Errorf("%w: read payload length: %v", errMalformed, err)
	}
	if length > maxFramePayload {
		return frame{}, fmt.Errorf("%w: payload length %d exceeds %d", errMalformed, length, maxFramePayload)
	}
	payload := frameBuffers.Get()
	if cap(payload) < int(length) {
		payload = make([]byte, length)
	} else {
		payload = payload[:length]
	}
	if _, err := io.ReadFull(r, payload); err != nil {
		frameBuffers.Put(payload)
		return frame{}, err
	}
	return frame{
		Type:      frameType(prefix[0]),
		Flags:     prefix[1],
		ChannelID: uint32(channelID),
		Payload:   payload,
	}, nil
}

func (f frame) writeHeader(w *bytesWriter) error {
	w.WriteU8(byte(f.Type))
	w.WriteU8(f.Flags)
	w.WriteUvarint(uint64(f.ChannelID))
	w.WriteUvarint(uint64(len(f.Payload)))
	return nil
}

// Write writes one frame to a bytesWriter.
func (f frame) Write(w *bytesWriter) error {
	if err := f.writeHeader(w); err != nil {
		return err
	}
	w.WriteN(f.Payload)
	return nil
}

// writeFrame writes one frame to w.
func writeFrame(w io.Writer, f frame) error {
	if len(f.Payload) > maxFramePayload {
		return fmt.Errorf("%w: payload length %d exceeds %d", errMalformed, len(f.Payload), maxFramePayload)
	}
	buf := frameBuffers.Get()
	writer := newBytesWriter(buf)
	if err := f.Write(writer); err != nil {
		frameBuffers.Put(buf)
		return err
	}
	data := writer.Bytes()
	n, err := w.Write(data)
	frameBuffers.Put(data)
	if err == nil && n != len(data) {
		return io.ErrShortWrite
	}
	return err
}
