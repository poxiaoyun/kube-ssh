package x11

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestNewRequest(t *testing.T) {
	request, err := NewRequest("MIT-MAGIC-COOKIE-1", "00112233445566778899aabbccddeeff", 0, false)
	if err != nil {
		t.Fatalf("NewRequest() error = %v", err)
	}
	if request.Protocol != "MIT-MAGIC-COOKIE-1" {
		t.Fatalf("Protocol = %q", request.Protocol)
	}
	if len(request.Cookie) != 16 || request.Cookie[0] != 0x00 || request.Cookie[15] != 0xff {
		t.Fatalf("Cookie = %x", request.Cookie)
	}
	if request.Screen != 0 || request.SingleConnection {
		t.Fatalf("request = %+v", request)
	}

	accepted := []struct {
		name     string
		protocol string
		cookie   string
	}{
		{"lowercase", "MIT-MAGIC-COOKIE-1", "aabb"},
		{"uppercase", "MIT-MAGIC-COOKIE-1", "AABB"},
		{"dot protocol", ".", "00"},
	}
	for _, test := range accepted {
		t.Run(test.name, func(t *testing.T) {
			if _, err := NewRequest(test.protocol, test.cookie, 1, true); err != nil {
				t.Fatalf("NewRequest() error = %v", err)
			}
		})
	}

	rejected := []struct {
		name     string
		protocol string
		cookie   string
	}{
		{"empty protocol", "", "00"},
		{"long protocol", strings.Repeat("a", MaxProtocolBytes+1), "00"},
		{"non-printable protocol", "MIT\x00", "00"},
		{"empty cookie", "MIT-MAGIC-COOKIE-1", ""},
		{"odd cookie", "MIT-MAGIC-COOKIE-1", "abc"},
		{"non-hex cookie", "MIT-MAGIC-COOKIE-1", "zz"},
		{"long cookie hex", "MIT-MAGIC-COOKIE-1", strings.Repeat("00", MaxCookieHexBytes/2+1)},
	}
	for _, test := range rejected {
		t.Run(test.name, func(t *testing.T) {
			if _, err := NewRequest(test.protocol, test.cookie, 0, false); err == nil {
				t.Fatal("NewRequest() error = nil")
			}
		})
	}
}

func TestAuthorityData(t *testing.T) {
	data := authorityData("host", 10, "MIT-MAGIC-COOKIE-1", []byte{1, 2, 3, 4})
	entries := parseAuthority(t, data)
	if len(entries) != 3 {
		t.Fatalf("entries = %d, want 3", len(entries))
	}
	if entries[0].family != familyWild || len(entries[0].address) != 0 {
		t.Fatalf("wild entry = %+v", entries[0])
	}
	if entries[1].family != familyLocal || string(entries[1].address) != "host" {
		t.Fatalf("local entry = %+v", entries[1])
	}
	if entries[2].family != familyInternet || string(entries[2].address) != string([]byte{127, 0, 0, 1}) {
		t.Fatalf("internet entry = %+v", entries[2])
	}
	for _, entry := range entries {
		if string(entry.number) != "10" || string(entry.name) != "MIT-MAGIC-COOKIE-1" || string(entry.data) != string([]byte{1, 2, 3, 4}) {
			t.Fatalf("entry = %+v", entry)
		}
	}
}

func TestWriteAuthorityFileMode(t *testing.T) {
	dir := t.TempDir()
	path, err := writeAuthority(dir, "host", 10, "MIT-MAGIC-COOKIE-1", []byte{1, 2})
	if err != nil {
		t.Fatalf("writeAuthority() error = %v", err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("Stat() error = %v", err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("mode = %o, want 600", info.Mode().Perm())
	}
}

func TestListenerSingleConnection(t *testing.T) {
	port := freeDisplayPort(t)
	request := Request{Protocol: "MIT-MAGIC-COOKIE-1", Cookie: []byte{1}, Screen: 0, SingleConnection: true}
	listener, err := listen(request, []int{port}, 4)
	if err != nil {
		t.Fatalf("listen() error = %v", err)
	}
	defer listener.Close()

	first := dialDisplay(t, port)
	defer first.Close()
	stream, origin, err := listener.Accept(context.Background())
	if err != nil {
		t.Fatalf("Accept() error = %v", err)
	}
	defer stream.Close()
	if origin.Host != "127.0.0.1" || origin.Port == 0 {
		t.Fatalf("origin = %+v", origin)
	}
	if _, err := first.Write([]byte("hello")); err != nil {
		t.Fatalf("Write() error = %v", err)
	}
	buf := make([]byte, 5)
	if _, err := io.ReadFull(stream, buf); err != nil {
		t.Fatalf("ReadFull() error = %v", err)
	}
	if string(buf) != "hello" {
		t.Fatalf("read = %q", buf)
	}

	if _, _, err := listener.Accept(context.Background()); !errors.Is(err, ErrStopped) {
		t.Fatalf("second Accept() error = %v, want ErrStopped", err)
	}
	if conn, err := net.DialTimeout("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)), 100*time.Millisecond); err == nil {
		_ = conn.Close()
		t.Fatal("second dial succeeded")
	}
}

func TestListenerStopAcceptingKeepsActiveStream(t *testing.T) {
	port := freeDisplayPort(t)
	request := Request{Protocol: "MIT-MAGIC-COOKIE-1", Cookie: []byte{1}}
	listener, err := listen(request, []int{port}, 4)
	if err != nil {
		t.Fatalf("listen() error = %v", err)
	}
	defer listener.Close()

	conn := dialDisplay(t, port)
	defer conn.Close()
	stream, _, err := listener.Accept(context.Background())
	if err != nil {
		t.Fatalf("Accept() error = %v", err)
	}
	defer stream.Close()

	if err := listener.StopAccepting(); err != nil {
		t.Fatalf("StopAccepting() error = %v", err)
	}
	if _, _, err := listener.Accept(context.Background()); !errors.Is(err, ErrStopped) {
		t.Fatalf("Accept() error = %v, want ErrStopped", err)
	}
	if _, err := conn.Write([]byte("ok")); err != nil {
		t.Fatalf("active stream Write() error = %v", err)
	}
	buf := make([]byte, 2)
	if _, err := io.ReadFull(stream, buf); err != nil {
		t.Fatalf("active stream ReadFull() error = %v", err)
	}
	if string(buf) != "ok" {
		t.Fatalf("read = %q", buf)
	}
}

func TestListenerCloseClosesActiveStream(t *testing.T) {
	port := freeDisplayPort(t)
	request := Request{Protocol: "MIT-MAGIC-COOKIE-1", Cookie: []byte{1}}
	listener, err := listen(request, []int{port}, 4)
	if err != nil {
		t.Fatalf("listen() error = %v", err)
	}
	conn := dialDisplay(t, port)
	defer conn.Close()
	stream, _, err := listener.Accept(context.Background())
	if err != nil {
		t.Fatalf("Accept() error = %v", err)
	}
	if err := listener.Close(); err != nil {
		t.Fatalf("Close() error = %v", err)
	}
	buf := make([]byte, 1)
	if _, err := stream.Read(buf); err == nil {
		t.Fatal("active stream remained readable after Close")
	}
}

func TestListenerConnectionLimit(t *testing.T) {
	port := freeDisplayPort(t)
	request := Request{Protocol: "MIT-MAGIC-COOKIE-1", Cookie: []byte{1}}
	listener, err := listen(request, []int{port}, 1)
	if err != nil {
		t.Fatalf("listen() error = %v", err)
	}
	defer listener.Close()

	first := dialDisplay(t, port)
	defer first.Close()
	stream, _, err := listener.Accept(context.Background())
	if err != nil {
		t.Fatalf("Accept() error = %v", err)
	}
	defer stream.Close()

	second := dialDisplay(t, port)
	defer second.Close()
	if _, _, err := listener.Accept(context.Background()); !errors.Is(err, ErrConnectionLimit) {
		t.Fatalf("Accept() error = %v, want ErrConnectionLimit", err)
	}
}

func TestListenNoDisplay(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("Listen() error = %v", err)
	}
	defer ln.Close()
	port := ln.Addr().(*net.TCPAddr).Port
	request := Request{Protocol: "MIT-MAGIC-COOKIE-1", Cookie: []byte{1}}
	if _, err := listen(request, []int{port}, 4); !errors.Is(err, ErrNoDisplay) {
		t.Fatalf("listen() error = %v, want ErrNoDisplay", err)
	}
}

func freeDisplayPort(t *testing.T) int {
	t.Helper()
	for port := displayBasePort + displayFirst; port <= displayBasePort+displayLast; port++ {
		ln, err := net.Listen("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)))
		if err != nil {
			continue
		}
		_ = ln.Close()
		return port
	}
	t.Skip("no free X11 display port")
	return 0
}

func dialDisplay(t *testing.T, port int) net.Conn {
	t.Helper()
	conn, err := net.DialTimeout("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)), time.Second)
	if err != nil {
		t.Fatalf("Dial() error = %v", err)
	}
	return conn
}

type authorityEntry struct {
	family  uint16
	address []byte
	number  []byte
	name    []byte
	data    []byte
}

func parseAuthority(t *testing.T, data []byte) []authorityEntry {
	t.Helper()
	var entries []authorityEntry
	for len(data) > 0 {
		var entry authorityEntry
		var ok bool
		entry.family, data, ok = readUint16(data)
		if !ok {
			t.Fatal("truncated family")
		}
		entry.address, data, ok = readBytes(data)
		if !ok {
			t.Fatal("truncated address")
		}
		entry.number, data, ok = readBytes(data)
		if !ok {
			t.Fatal("truncated number")
		}
		entry.name, data, ok = readBytes(data)
		if !ok {
			t.Fatal("truncated name")
		}
		entry.data, data, ok = readBytes(data)
		if !ok {
			t.Fatal("truncated data")
		}
		entries = append(entries, entry)
	}
	return entries
}

func readUint16(data []byte) (uint16, []byte, bool) {
	if len(data) < 2 {
		return 0, data, false
	}
	return binary.BigEndian.Uint16(data), data[2:], true
}

func readBytes(data []byte) ([]byte, []byte, bool) {
	length, data, ok := readUint16(data)
	if !ok || int(length) > len(data) {
		return nil, data, false
	}
	return data[:length], data[length:], true
}
