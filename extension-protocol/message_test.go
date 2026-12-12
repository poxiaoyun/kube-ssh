package extensionprotocol

import (
	"bytes"
	"testing"
)

func TestChannelOpenRoundTrip(t *testing.T) {
	want := channelOpen{
		ChannelType:     "scp",
		SessionID:       "s-1",
		ParentChannelID: 9,
		Data:            []byte{1, 2, 3},
	}
	payload, err := encodeChannelOpen(want)
	if err != nil {
		t.Fatalf("encode: %v", err)
	}
	got, err := decodeChannelOpen(payload)
	if err != nil {
		t.Fatalf("decode: %v", err)
	}
	if got.ChannelType != want.ChannelType || got.SessionID != want.SessionID || got.ParentChannelID != want.ParentChannelID || !bytes.Equal(got.Data, want.Data) {
		t.Fatalf("channel open = %#v, want %#v", got, want)
	}
}

func TestChannelRequestRoundTrip(t *testing.T) {
	want := channelRequest{
		RequestID:   1,
		RequestType: "x11-req",
		SessionID:   "s-1",
		Payload:     []byte{4, 5},
	}
	payload, err := encodeChannelRequest(want)
	if err != nil {
		t.Fatalf("encode: %v", err)
	}
	got, err := decodeChannelRequest(payload)
	if err != nil {
		t.Fatalf("decode: %v", err)
	}
	if got.RequestID != want.RequestID || got.RequestType != want.RequestType || got.SessionID != want.SessionID || !bytes.Equal(got.Payload, want.Payload) {
		t.Fatalf("channel request = %#v, want %#v", got, want)
	}
}

func TestChannelSuccessRoundTrip(t *testing.T) {
	want := channelSuccess{
		RequestID: 2,
		Payload:   []byte{6},
		Env:       map[string]string{"XAUTHORITY": "/tmp/xauth", "DISPLAY": ":10"},
	}
	payload, err := encodeChannelSuccess(want)
	if err != nil {
		t.Fatalf("encode: %v", err)
	}
	got, err := decodeChannelSuccess(payload)
	if err != nil {
		t.Fatalf("decode: %v", err)
	}
	if got.RequestID != want.RequestID || !bytes.Equal(got.Payload, want.Payload) || len(got.Env) != 2 || got.Env["DISPLAY"] != ":10" || got.Env["XAUTHORITY"] != "/tmp/xauth" {
		t.Fatalf("channel success = %#v, want %#v", got, want)
	}
}

func TestChannelFailureRoundTrip(t *testing.T) {
	want := channelFailure{RequestID: 3, Code: ErrorPermissionDenied, Message: "denied"}
	payload, err := encodeChannelFailure(want)
	if err != nil {
		t.Fatalf("encode: %v", err)
	}
	got, err := decodeChannelFailure(payload)
	if err != nil {
		t.Fatalf("decode: %v", err)
	}
	if got.RequestID != want.RequestID || got.Code != want.Code || got.Message != want.Message {
		t.Fatalf("channel failure = %#v, want %#v", got, want)
	}
}

func TestChannelExitRoundTrip(t *testing.T) {
	payload, err := encodeChannelExit(channelExit{ExitCode: 7})
	if err != nil {
		t.Fatalf("encode: %v", err)
	}
	got, err := decodeChannelExit(payload)
	if err != nil {
		t.Fatalf("decode: %v", err)
	}
	if got.ExitCode != 7 {
		t.Fatalf("exit code = %d", got.ExitCode)
	}
}

func TestSessionCloseRoundTrip(t *testing.T) {
	payload, err := encodeSessionClose(sessionClose{SessionID: "s-1"})
	if err != nil {
		t.Fatalf("encode: %v", err)
	}
	got, err := decodeSessionClose(payload)
	if err != nil {
		t.Fatalf("decode: %v", err)
	}
	if got.SessionID != "s-1" {
		t.Fatalf("session id = %q", got.SessionID)
	}
}

func TestDecodeSkipsUnknownField(t *testing.T) {
	var writer bytesWriter
	writer.WriteField(0x7f, []byte{1, 2, 3})
	writer.WriteStringField(tagChannelType, "sftp")
	got, err := decodeChannelOpen(writer.Bytes())
	if err != nil {
		t.Fatalf("decode: %v", err)
	}
	if got.ChannelType != "sftp" {
		t.Fatalf("channel type = %q", got.ChannelType)
	}
}
