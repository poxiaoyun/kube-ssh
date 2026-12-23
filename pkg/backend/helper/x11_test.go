package helper

import (
	"bytes"
	"encoding/hex"
	"io"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/hashicorp/yamux"
	"golang.org/x/crypto/ssh"
	protocol "xiaoshiai.cn/kube-ssh/extension-protocol"
)

func marshalX11Req(single bool, proto, cookieHex string, screen uint32) []byte {
	return ssh.Marshal(struct {
		SingleConnection bool
		AuthProtocol     string
		AuthCookie       string
		Screen           uint32
	}{single, proto, cookieHex, screen})
}

func TestDecodeX11RequestValidation(t *testing.T) {
	cookieHex := hex.EncodeToString(bytes.Repeat([]byte{0x0a}, 16))
	req, err := decodeX11Request(marshalX11Req(true, "MIT-MAGIC-COOKIE-1", cookieHex, 2))
	if err != nil {
		t.Fatalf("decodeX11Request(valid) error = %v", err)
	}
	if req.Protocol != "MIT-MAGIC-COOKIE-1" || !req.SingleConnection || req.Screen != 2 || len(req.Cookie) != 16 {
		t.Fatalf("decoded = %+v", req)
	}

	cases := map[string][]byte{
		"empty protocol":         marshalX11Req(false, "", cookieHex, 0),
		"oversize protocol":      marshalX11Req(false, strings.Repeat("A", x11MaxProtocolBytes+1), cookieHex, 0),
		"non-printable protocol": marshalX11Req(false, "MIT\nCOOKIE", cookieHex, 0),
		"empty cookie":           marshalX11Req(false, "MIT-MAGIC-COOKIE-1", "", 0),
		"bad hex cookie":         marshalX11Req(false, "MIT-MAGIC-COOKIE-1", "zzzz", 0),
		"oversize cookie":        marshalX11Req(false, "MIT-MAGIC-COOKIE-1", strings.Repeat("aa", x11MaxCookieBytes+1), 0),
	}
	for name, payload := range cases {
		if _, err := decodeX11Request(payload); err == nil {
			t.Fatalf("decodeX11Request(%s) succeeded, want error", name)
		}
	}
}

func TestRunListenerX11ForwardingAndCleanup(t *testing.T) {
	t.Setenv("XDG_RUNTIME_DIR", t.TempDir())
	gatewayConn, helperConn := net.Pipe()
	done := make(chan error, 1)
	go func() {
		done <- RunListener(t.Context(), CommandX11, helperConn)
	}()

	mux, err := yamux.Client(gatewayConn, protocol.YamuxConfig())
	if err != nil {
		t.Fatal(err)
	}
	defer mux.Close()

	control, err := mux.OpenStream()
	if err != nil {
		t.Fatal(err)
	}
	cookieHex := hex.EncodeToString(bytes.Repeat([]byte{0x02}, 16))
	if err := protocol.WritePayload(control, marshalX11Req(false, "MIT-MAGIC-COOKIE-1", cookieHex, 1)); err != nil {
		t.Fatal(err)
	}
	replyBytes, err := protocol.ReadReply(control)
	if err != nil {
		t.Fatalf("ReadReply() error = %v", err)
	}
	var reply struct {
		Display    string
		Xauthority string
	}
	if err := ssh.Unmarshal(replyBytes, &reply); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(reply.Display, "127.0.0.1:") || !strings.HasSuffix(reply.Display, ".1") {
		t.Fatalf("DISPLAY = %q", reply.Display)
	}

	info, err := os.Stat(reply.Xauthority)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("Xauthority mode = %o, want 600", info.Mode().Perm())
	}
	dirInfo, err := os.Stat(filepath.Dir(reply.Xauthority))
	if err != nil {
		t.Fatal(err)
	}
	if dirInfo.Mode().Perm() != 0o700 {
		t.Fatalf("Xauthority dir mode = %o, want 700", dirInfo.Mode().Perm())
	}

	port := displayPortFromEnv(t, reply.Display)
	app, err := net.DialTimeout("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)), time.Second)
	if err != nil {
		t.Fatalf("dial display: %v", err)
	}
	defer app.Close()

	rawReverse, err := mux.AcceptStream()
	if err != nil {
		t.Fatal(err)
	}
	reverse := protocol.WrapYamuxStream(rawReverse)
	defer reverse.Close()
	originBytes, err := protocol.ReadPayload(reverse)
	if err != nil {
		t.Fatal(err)
	}
	var origin struct {
		Host string
		Port uint32
	}
	if err := ssh.Unmarshal(originBytes, &origin); err != nil {
		t.Fatal(err)
	}
	if origin.Host != "127.0.0.1" || origin.Port == 0 {
		t.Fatalf("origin = %+v", origin)
	}
	if err := protocol.WriteReply(reverse, nil, nil); err != nil {
		t.Fatal(err)
	}

	// Stop acceptance via control EOF while the open application stream drains.
	if err := control.Close(); err != nil {
		t.Fatal(err)
	}
	if data, err := io.ReadAll(control); err != nil || len(data) != 0 {
		t.Fatalf("control stop ack = (%q, %v), want EOF", data, err)
	}
	if _, err := os.Stat(reply.Xauthority); !os.IsNotExist(err) {
		t.Fatalf("Xauthority still exists after stop: %v", err)
	}

	if _, err := io.WriteString(app, "ping"); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 4)
	if _, err := io.ReadFull(reverse, buf); err != nil || string(buf) != "ping" {
		t.Fatalf("reverse read = (%q, %v)", buf, err)
	}
	_ = app.Close()
	_ = reverse.Close()
	_ = mux.Close()
	_ = gatewayConn.Close()

	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("RunListener(x11) error = %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("RunListener(x11) did not exit")
	}
}

func TestRunListenerX11SingleConnection(t *testing.T) {
	t.Setenv("XDG_RUNTIME_DIR", t.TempDir())
	gatewayConn, helperConn := net.Pipe()
	done := make(chan error, 1)
	go func() {
		done <- RunListener(t.Context(), CommandX11, helperConn)
	}()

	mux, err := yamux.Client(gatewayConn, protocol.YamuxConfig())
	if err != nil {
		t.Fatal(err)
	}
	defer mux.Close()

	control, err := mux.OpenStream()
	if err != nil {
		t.Fatal(err)
	}
	cookieHex := hex.EncodeToString(bytes.Repeat([]byte{0x03}, 16))
	if err := protocol.WritePayload(control, marshalX11Req(true, "MIT-MAGIC-COOKIE-1", cookieHex, 0)); err != nil {
		t.Fatal(err)
	}
	replyBytes, err := protocol.ReadReply(control)
	if err != nil {
		t.Fatal(err)
	}
	var reply struct {
		Display    string
		Xauthority string
	}
	if err := ssh.Unmarshal(replyBytes, &reply); err != nil {
		t.Fatal(err)
	}

	port := displayPortFromEnv(t, reply.Display)
	first, err := net.DialTimeout("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer first.Close()

	rawReverse, err := mux.AcceptStream()
	if err != nil {
		t.Fatal(err)
	}
	reverse := protocol.WrapYamuxStream(rawReverse)
	if _, err := protocol.ReadPayload(reverse); err != nil {
		t.Fatal(err)
	}
	if err := protocol.WriteReply(reverse, nil, nil); err != nil {
		t.Fatal(err)
	}

	// SingleConnection closes the listener and removes Xauthority after the first accept.
	if _, err := io.ReadAll(control); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(reply.Xauthority); !os.IsNotExist(err) {
		t.Fatalf("Xauthority still exists after single connection: %v", err)
	}
	if second, err := net.DialTimeout("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)), 200*time.Millisecond); err == nil {
		_ = second.Close()
		t.Fatal("single-connection display accepted a second connection")
	}

	// First stream still works after listener stopped.
	if _, err := io.WriteString(first, "ok"); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 2)
	if _, err := io.ReadFull(reverse, buf); err != nil || string(buf) != "ok" {
		t.Fatalf("single stream read = (%q, %v)", buf, err)
	}
	_ = first.Close()
	_ = reverse.Close()
	_ = control.Close()
	_ = mux.Close()
	_ = gatewayConn.Close()

	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("RunListener(x11 single) error = %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("RunListener(x11 single) did not exit")
	}
}

func displayPortFromEnv(t *testing.T, display string) int {
	t.Helper()
	_, rest, ok := strings.Cut(display, ":")
	if !ok {
		t.Fatalf("invalid DISPLAY %q", display)
	}
	numText, _, _ := strings.Cut(rest, ".")
	num, err := strconv.Atoi(numText)
	if err != nil {
		t.Fatalf("invalid display number in %q: %v", display, err)
	}
	return x11BasePort + num
}
