package extensionprotocol

import (
	"bytes"
	"errors"
	"testing"
)

func TestBytesReaderWriterRoundTrip(t *testing.T) {
	var writer bytesWriter
	writer.WriteU8(1)
	writer.WriteUint16(2)
	writer.WriteUint32(3)
	writer.WriteUint64(4)
	writer.WriteString("sftp")
	writer.WriteBytes([]byte{5, 6})
	writer.WriteField(7, []byte{8, 9})

	reader := newBytesReader(writer.Bytes())
	if got, _ := reader.ReadU8(); got != 1 {
		t.Fatalf("byte = %d", got)
	}
	if got, _ := reader.ReadUint16(); got != 2 {
		t.Fatalf("uint16 = %d", got)
	}
	if got, _ := reader.ReadUint32(); got != 3 {
		t.Fatalf("uint32 = %d", got)
	}
	if got, _ := reader.ReadUint64(); got != 4 {
		t.Fatalf("uint64 = %d", got)
	}
	if got, _ := reader.ReadString(); got != "sftp" {
		t.Fatalf("string = %q", got)
	}
	if got, _ := reader.ReadBytes(); !bytes.Equal(got, []byte{5, 6}) {
		t.Fatalf("bytes = %v", got)
	}
	tag, value, err := reader.ReadField()
	if err != nil {
		t.Fatalf("field: %v", err)
	}
	if tag != 7 || !bytes.Equal(value, []byte{8, 9}) {
		t.Fatalf("field = %d %v", tag, value)
	}
	if reader.Remaining() != 0 {
		t.Fatalf("remaining = %d", reader.Remaining())
	}
}

func TestBytesReaderRejectsTruncatedValues(t *testing.T) {
	reader := newBytesReader([]byte{4, 'a'})
	if _, err := reader.ReadString(); !errors.Is(err, errMalformed) {
		t.Fatalf("string error = %v, want errMalformed", err)
	}
}

func TestStringRoundTripAcrossVarintWidths(t *testing.T) {
	for _, size := range []int{0, 1, 127, 128, 1 << 16} {
		var writer bytesWriter
		value := string(make([]byte, size))
		writer.WriteString(value)
		reader := newBytesReader(writer.Bytes())
		got, err := reader.ReadString()
		if err != nil {
			t.Fatalf("decode string size %d: %v", size, err)
		}
		if got != value {
			t.Fatalf("string size %d did not round trip", size)
		}
	}
}
