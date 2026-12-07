package x11

import (
	"encoding/hex"
	"fmt"
)

const (
	// MaxProtocolBytes bounds the X11 authentication protocol name.
	MaxProtocolBytes = 64
	// MaxCookieHexBytes bounds the hexadecimal cookie accepted from SSH.
	MaxCookieHexBytes = 8192
	// MaxCookieBytes bounds the decoded authentication cookie.
	MaxCookieBytes = 4096
)

// Request is the validated X11 session setup data.
type Request struct {
	Protocol         string
	Cookie           []byte
	Screen           uint32
	SingleConnection bool
}

// NewRequest validates SSH x11-req fields and decodes the hexadecimal cookie.
func NewRequest(protocol, cookieHex string, screen uint32, single bool) (Request, error) {
	if len(cookieHex) > MaxCookieHexBytes {
		return Request{}, fmt.Errorf("x11 cookie is too long: %d hex bytes", len(cookieHex))
	}
	cookie, err := hex.DecodeString(cookieHex)
	if err != nil {
		return Request{}, fmt.Errorf("decode x11 cookie: %w", err)
	}
	request := Request{
		Protocol:         protocol,
		Cookie:           cookie,
		Screen:           screen,
		SingleConnection: single,
	}
	if err := request.Validate(); err != nil {
		return Request{}, err
	}
	return request, nil
}

// Validate checks request fields that the X11 listener and Xauthority writer
// require.
func (r Request) Validate() error {
	if r.Protocol == "" {
		return fmt.Errorf("x11 authentication protocol is empty")
	}
	if len(r.Protocol) > MaxProtocolBytes {
		return fmt.Errorf("x11 authentication protocol is too long: %d bytes", len(r.Protocol))
	}
	for i := 0; i < len(r.Protocol); i++ {
		if r.Protocol[i] < 0x20 || r.Protocol[i] > 0x7e {
			return fmt.Errorf("x11 authentication protocol contains a non-printable byte at %d", i)
		}
	}
	if len(r.Cookie) == 0 {
		return fmt.Errorf("x11 authentication cookie is empty")
	}
	if len(r.Cookie) > MaxCookieBytes {
		return fmt.Errorf("x11 authentication cookie is too long: %d bytes", len(r.Cookie))
	}
	return nil
}
