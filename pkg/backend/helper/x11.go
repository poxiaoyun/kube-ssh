package helper

import (
	"context"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"sync"

	"golang.org/x/crypto/ssh"
)

const (
	x11BasePort         = 6000
	x11DisplayFirst     = 10
	x11DisplayLast      = 63
	x11MaxProtocolBytes = 64
	x11MaxCookieHex     = 8192
	x11MaxCookieBytes   = 4096

	xauthFamilyInternet = 0
	xauthFamilyLocal    = 256
	xauthFamilyWild     = 65535
)

type x11Request struct {
	Protocol         string
	Cookie           []byte
	Screen           uint32
	SingleConnection bool
}

func decodeX11Request(payload []byte) (x11Request, error) {
	var wire struct {
		SingleConnection bool
		AuthProtocol     string
		AuthCookie       string
		Screen           uint32
	}
	if err := ssh.Unmarshal(payload, &wire); err != nil {
		return x11Request{}, fmt.Errorf("decode x11-req: %w", err)
	}
	if wire.AuthProtocol == "" || len(wire.AuthProtocol) > x11MaxProtocolBytes {
		return x11Request{}, errors.New("invalid x11 authentication protocol length")
	}
	for i := 0; i < len(wire.AuthProtocol); i++ {
		if wire.AuthProtocol[i] < 0x20 || wire.AuthProtocol[i] > 0x7e {
			return x11Request{}, errors.New("x11 authentication protocol contains non-printable byte")
		}
	}
	if len(wire.AuthCookie) == 0 || len(wire.AuthCookie) > x11MaxCookieHex {
		return x11Request{}, errors.New("invalid x11 authentication cookie length")
	}
	cookie, err := hex.DecodeString(wire.AuthCookie)
	if err != nil {
		return x11Request{}, fmt.Errorf("decode x11 cookie: %w", err)
	}
	if len(cookie) == 0 || len(cookie) > x11MaxCookieBytes {
		return x11Request{}, errors.New("invalid x11 decoded cookie length")
	}
	return x11Request{
		Protocol:         wire.AuthProtocol,
		Cookie:           cookie,
		Screen:           wire.Screen,
		SingleConnection: wire.SingleConnection,
	}, nil
}

// openX11Listener binds one loopback display (127.0.0.1:6010-6063) and writes
// a private Xauthority file in a 0700 directory.
func openX11Listener(ctx context.Context, payload []byte) (openedListener, error) {
	req, err := decodeX11Request(payload)
	if err != nil {
		return openedListener{}, err
	}
	var config net.ListenConfig
	var (
		listener net.Listener
		display  int
	)
	for candidate := x11DisplayFirst; candidate <= x11DisplayLast; candidate++ {
		addr := net.JoinHostPort("127.0.0.1", strconv.Itoa(x11BasePort+candidate))
		ln, err := config.Listen(ctx, "tcp", addr)
		if err != nil {
			continue
		}
		listener = ln
		display = candidate
		break
	}
	if listener == nil {
		return openedListener{}, errors.New("no X11 display available")
	}

	dir, err := os.MkdirTemp(os.Getenv("XDG_RUNTIME_DIR"), "kube-ssh-x11-")
	if err != nil {
		_ = listener.Close()
		return openedListener{}, fmt.Errorf("create X11 authority directory: %w", err)
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		_ = listener.Close()
		_ = os.RemoveAll(dir)
		return openedListener{}, fmt.Errorf("secure X11 authority directory: %w", err)
	}
	hostname, err := os.Hostname()
	if err != nil || hostname == "" {
		hostname = "localhost"
	}
	authorityPath, err := writeXAuthority(dir, hostname, display, req.Protocol, req.Cookie)
	if err != nil {
		_ = listener.Close()
		_ = os.RemoveAll(dir)
		return openedListener{}, err
	}
	destroy := sync.OnceFunc(func() {
		_ = listener.Close()
		_ = os.RemoveAll(dir)
	})
	if req.SingleConnection {
		listener = &singleConnListener{Listener: listener, afterFirst: destroy}
	}
	reply := ssh.Marshal(struct {
		Display    string
		Xauthority string
	}{
		Display:    fmt.Sprintf("127.0.0.1:%d.%d", display, req.Screen),
		Xauthority: authorityPath,
	})
	return openedListener{listener: listener, reply: reply, destroy: destroy}, nil
}

// singleConnListener closes the underlying listener and runs its teardown hook
// immediately after accepting the first connection.
type singleConnListener struct {
	net.Listener
	afterFirst func()
}

func (l *singleConnListener) Accept() (net.Conn, error) {
	conn, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	l.afterFirst()
	return conn, nil
}

// writeXAuthority writes wildcard, local-hostname, and 127.0.0.1 entries so
// libX11 clients authenticate without invoking xauth.
func writeXAuthority(dir, hostname string, display int, protocol string, cookie []byte) (string, error) {
	path := filepath.Join(dir, "Xauthority")
	number := strconv.Itoa(display)
	var data []byte
	data = appendXAuthEntry(data, xauthFamilyWild, nil, number, protocol, cookie)
	data = appendXAuthEntry(data, xauthFamilyLocal, []byte(hostname), number, protocol, cookie)
	data = appendXAuthEntry(data, xauthFamilyInternet, []byte{127, 0, 0, 1}, number, protocol, cookie)
	if err := os.WriteFile(path, data, 0o600); err != nil {
		return "", fmt.Errorf("write Xauthority: %w", err)
	}
	return path, nil
}

func appendXAuthEntry(dst []byte, family uint16, address []byte, number, name string, cookie []byte) []byte {
	dst = binary.BigEndian.AppendUint16(dst, family)
	dst = appendXAuthBytes(dst, address)
	dst = appendXAuthBytes(dst, []byte(number))
	dst = appendXAuthBytes(dst, []byte(name))
	dst = appendXAuthBytes(dst, cookie)
	return dst
}

func appendXAuthBytes(dst, value []byte) []byte {
	dst = binary.BigEndian.AppendUint16(dst, uint16(len(value)))
	return append(dst, value...)
}
