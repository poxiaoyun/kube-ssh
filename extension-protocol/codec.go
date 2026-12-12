package extensionprotocol

import (
	"encoding/binary"
	"fmt"
	"sync"
)

type bufferPool struct {
	pool sync.Pool
}

func newBufferPool(size int) *bufferPool {
	return &bufferPool{pool: sync.Pool{New: func() any { return make([]byte, 0, size) }}}
}

func (p *bufferPool) Get() []byte {
	return p.pool.Get().([]byte)[:0]
}

func (p *bufferPool) Put(buf []byte) {
	p.pool.Put(buf[:0])
}

// writeable writes itself to a bytesWriter.
type writeable interface {
	Write(*bytesWriter) error
}

// bytesWriter appends protocol primitives to a byte slice.
type bytesWriter struct {
	buf []byte
}

// newBytesWriter returns a writer over buf. The writer appends within the
// slice capacity and grows the slice when needed.
func newBytesWriter(buf []byte) *bytesWriter {
	return &bytesWriter{buf: buf}
}

// WriteU8 appends one byte.
func (w *bytesWriter) WriteU8(value uint8) {
	w.buf = append(w.buf, value)
}

// WriteUint16 appends a big-endian uint16.
func (w *bytesWriter) WriteUint16(value uint16) {
	w.buf = binary.BigEndian.AppendUint16(w.buf, value)
}

// WriteUint32 appends a big-endian uint32.
func (w *bytesWriter) WriteUint32(value uint32) {
	w.buf = binary.BigEndian.AppendUint32(w.buf, value)
}

// WriteUint64 appends a big-endian uint64.
func (w *bytesWriter) WriteUint64(value uint64) {
	w.buf = binary.BigEndian.AppendUint64(w.buf, value)
}

// WriteUvarint appends an unsigned LEB128 integer.
func (w *bytesWriter) WriteUvarint(value uint64) {
	w.buf = binary.AppendUvarint(w.buf, value)
}

// WriteString appends a varint length followed by UTF-8 bytes.
func (w *bytesWriter) WriteString(value string) {
	w.WriteUvarint(uint64(len(value)))
	w.buf = append(w.buf, value...)
}

// WriteBytes appends a varint length followed by raw bytes.
func (w *bytesWriter) WriteBytes(value []byte) {
	w.WriteUvarint(uint64(len(value)))
	w.WriteN(value)
}

// WriteN appends raw bytes.
func (w *bytesWriter) WriteN(value []byte) {
	w.buf = append(w.buf, value...)
}

// WriteField appends a tag, a varint value length, and the value.
func (w *bytesWriter) WriteField(tag uint8, value []byte) {
	w.WriteU8(tag)
	w.WriteBytes(value)
}

// WriteStringField appends a field whose value is a varint-length string.
func (w *bytesWriter) WriteStringField(tag uint8, value string) {
	var field bytesWriter
	field.WriteString(value)
	w.WriteField(tag, field.Bytes())
}

// Bytes returns the encoded bytes.
func (w *bytesWriter) Bytes() []byte {
	return w.buf
}

// bytesReader reads protocol primitives from a byte slice.
type bytesReader struct {
	buf []byte
	off int
}

// newBytesReader returns a reader over data.
func newBytesReader(data []byte) *bytesReader {
	return &bytesReader{buf: data}
}

// Remaining returns the number of unread bytes.
func (r *bytesReader) Remaining() int {
	return len(r.buf) - r.off
}

// ReadU8 reads one byte.
func (r *bytesReader) ReadU8() (uint8, error) {
	if r.Remaining() < 1 {
		return 0, fmt.Errorf("%w: uint8 requires 1 byte", errMalformed)
	}
	value := r.buf[r.off]
	r.off++
	return value, nil
}

// ReadUint16 reads a big-endian uint16.
func (r *bytesReader) ReadUint16() (uint16, error) {
	if r.Remaining() < 2 {
		return 0, fmt.Errorf("%w: uint16 requires 2 bytes", errMalformed)
	}
	value := binary.BigEndian.Uint16(r.buf[r.off:])
	r.off += 2
	return value, nil
}

// ReadUint32 reads a big-endian uint32.
func (r *bytesReader) ReadUint32() (uint32, error) {
	if r.Remaining() < 4 {
		return 0, fmt.Errorf("%w: uint32 requires 4 bytes", errMalformed)
	}
	value := binary.BigEndian.Uint32(r.buf[r.off:])
	r.off += 4
	return value, nil
}

// ReadUint64 reads a big-endian uint64.
func (r *bytesReader) ReadUint64() (uint64, error) {
	if r.Remaining() < 8 {
		return 0, fmt.Errorf("%w: uint64 requires 8 bytes", errMalformed)
	}
	value := binary.BigEndian.Uint64(r.buf[r.off:])
	r.off += 8
	return value, nil
}

// ReadUvarint reads an unsigned LEB128 integer.
func (r *bytesReader) ReadUvarint() (uint64, error) {
	value, n := binary.Uvarint(r.buf[r.off:])
	if n == 0 {
		return 0, fmt.Errorf("%w: truncated varint", errMalformed)
	}
	if n < 0 {
		return 0, fmt.Errorf("%w: varint overflow", errMalformed)
	}
	r.off += n
	return value, nil
}

// ReadString reads a varint length followed by UTF-8 bytes.
func (r *bytesReader) ReadString() (string, error) {
	length, err := r.ReadUvarint()
	if err != nil {
		return "", err
	}
	if length > uint64(r.Remaining()) {
		return "", fmt.Errorf("%w: string length %d exceeds remaining %d", errMalformed, length, r.Remaining())
	}
	value := string(r.buf[r.off : r.off+int(length)])
	r.off += int(length)
	return value, nil
}

// ReadBytes reads a varint length followed by raw bytes.
func (r *bytesReader) ReadBytes() ([]byte, error) {
	length, err := r.ReadUvarint()
	if err != nil {
		return nil, err
	}
	if length > uint64(r.Remaining()) {
		return nil, fmt.Errorf("%w: blob length %d exceeds remaining %d", errMalformed, length, r.Remaining())
	}
	value := r.buf[r.off : r.off+int(length)]
	r.off += int(length)
	return value, nil
}

// ReadField reads one tag, a varint value length, and the value.
func (r *bytesReader) ReadField() (uint8, []byte, error) {
	tag, err := r.ReadU8()
	if err != nil {
		return 0, nil, err
	}
	value, err := r.ReadBytes()
	if err != nil {
		return 0, nil, err
	}
	return tag, value, nil
}
