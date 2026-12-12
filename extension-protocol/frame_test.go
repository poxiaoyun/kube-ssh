package extensionprotocol

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"testing"
)

func TestFrameRoundTrip(t *testing.T) {
	want := frame{
		Type:      typeChannelOpen,
		ChannelID: 3,
		Payload:   []byte{0x03, 0, 0, 0, 4, 's', 'f', 't', 'p'},
	}
	var buf bytes.Buffer
	if err := writeFrame(&buf, want); err != nil {
		t.Fatalf("write frame: %v", err)
	}
	got, err := readFrame(bufio.NewReader(&buf))
	if err != nil {
		t.Fatalf("read frame: %v", err)
	}
	defer got.release()
	if got.Type != want.Type || got.ChannelID != want.ChannelID || !bytes.Equal(got.Payload, want.Payload) {
		t.Fatalf("frame = %#v, want %#v", got, want)
	}
}

func TestFrameRejectsOversizedPayload(t *testing.T) {
	data := []byte{byte(typeChannelOpen), 0, 0}
	data = binary.AppendUvarint(data, maxFramePayload+1)
	if _, err := readFrame(bufio.NewReader(bytes.NewReader(data))); !errors.Is(err, errMalformed) {
		t.Fatalf("read error = %v, want errMalformed", err)
	}
}

func TestFrameRejectsChannelIDOverflow(t *testing.T) {
	data := []byte{byte(typeChannelOpen), 0}
	data = binary.AppendUvarint(data, maxChannelID+1)
	data = binary.AppendUvarint(data, 0)
	if _, err := readFrame(bufio.NewReader(bytes.NewReader(data))); !errors.Is(err, errMalformed) {
		t.Fatalf("read error = %v, want errMalformed", err)
	}
}

func TestFrameReadTruncated(t *testing.T) {
	var buf bytes.Buffer
	if err := writeFrame(&buf, frame{Type: typeChannelOpen, ChannelID: 1, Payload: []byte{1, 2}}); err != nil {
		t.Fatalf("write frame: %v", err)
	}
	data := buf.Bytes()
	if _, err := readFrame(bufio.NewReader(bytes.NewReader(data[:len(data)-1]))); !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatalf("read error = %v, want ErrUnexpectedEOF", err)
	}
}

type writerFunc func([]byte) (int, error)

func (f writerFunc) Write(p []byte) (int, error) { return f(p) }

func TestWriteFrameUsesOneWrite(t *testing.T) {
	var target struct {
		writes int
		buf    bytes.Buffer
	}
	writer := writerFunc(func(p []byte) (int, error) {
		target.writes++
		return target.buf.Write(p)
	})
	if err := writeFrame(writer, frame{
		Type:      typeChannelOpen,
		ChannelID: 1,
		Payload:   []byte("payload"),
	}); err != nil {
		t.Fatalf("write frame: %v", err)
	}
	if target.writes != 1 {
		t.Fatalf("writes = %d, want 1", target.writes)
	}
}

func TestWriteFrameRejectsOversizedPayload(t *testing.T) {
	writer := writerFunc(func([]byte) (int, error) { return 0, nil })
	err := writeFrame(writer, frame{Payload: make([]byte, maxFramePayload+1)})
	if !errors.Is(err, errMalformed) {
		t.Fatalf("write error = %v, want errMalformed", err)
	}
}
