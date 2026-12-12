package extensionprotocol_test

import (
	"bytes"
	"errors"
	"io"
	"strings"
	"testing"

	protocol "xiaoshiai.cn/kube-ssh/extension-protocol"
)

func TestPayload(t *testing.T) {
	var buf bytes.Buffer
	if err := protocol.WritePayload(&buf, []byte("hi")); err != nil {
		t.Fatal(err)
	}
	if want := []byte{0, 2, 'h', 'i'}; !bytes.Equal(buf.Bytes(), want) {
		t.Fatalf("encoded payload = %x, want %x", buf.Bytes(), want)
	}
	buf.WriteString("raw data")
	if payload, err := protocol.ReadPayload(&buf); err != nil || string(payload) != "hi" || buf.String() != "raw data" {
		t.Fatalf("read payload = %q, %v; remaining %q", payload, err, &buf)
	}
	if _, err := protocol.ReadPayload(bytes.NewReader([]byte{0, 2, 'h'})); !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatalf("truncated payload error = %v", err)
	}
	if _, err := protocol.ReadPayload(bytes.NewReader([]byte{0x40, 1})); err == nil || errors.Is(err, io.EOF) {
		t.Fatalf("oversize prefix error = %v, want rejection before reading body", err)
	}
	if err := protocol.WritePayload(io.Discard, make([]byte, (16<<10)+1)); err == nil {
		t.Fatal("accepted oversized payload")
	}
}

func TestReply(t *testing.T) {
	var buf bytes.Buffer
	if err := protocol.WriteReply(&buf, []byte("ok"), nil); err != nil {
		t.Fatal(err)
	}
	if want := []byte{0, 0, 2, 'o', 'k'}; !bytes.Equal(buf.Bytes(), want) {
		t.Fatalf("success reply = %x, want %x", buf.Bytes(), want)
	}
	if payload, err := protocol.ReadReply(&buf); err != nil || string(payload) != "ok" {
		t.Fatalf("success reply = %q, %v", payload, err)
	}
	message := strings.Repeat("e", 16<<10)
	if err := protocol.WriteReply(&buf, []byte("ignore"), errors.New(message+"f")); err != nil {
		t.Fatal(err)
	}
	if payload, err := protocol.ReadReply(&buf); len(payload) != 0 || err == nil || err.Error() != message {
		t.Fatalf("failure reply did not contain the bounded diagnostic")
	}
}
