package x11

import (
	"encoding/binary"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
)

const (
	familyInternet = 0
	familyLocal    = 256
	familyWild     = 65535

	xauthorityName = "Xauthority"
)

// writeAuthority writes a private Xauthority file for one display.
func writeAuthority(dir, hostname string, display int, protocol string, cookie []byte) (string, error) {
	path := filepath.Join(dir, xauthorityName)
	data := authorityData(hostname, display, protocol, cookie)
	if err := os.WriteFile(path, data, 0o600); err != nil {
		return "", fmt.Errorf("write Xauthority: %w", err)
	}
	return path, nil
}

// authorityData encodes wildcard, local, and 127.0.0.1 entries for maximum
// libX11 compatibility.
func authorityData(hostname string, display int, protocol string, cookie []byte) []byte {
	number := strconv.Itoa(display)
	var data []byte
	data = appendAuthority(data, familyWild, nil, number, protocol, cookie)
	data = appendAuthority(data, familyLocal, []byte(hostname), number, protocol, cookie)
	data = appendAuthority(data, familyInternet, []byte{127, 0, 0, 1}, number, protocol, cookie)
	return data
}

func appendAuthority(dst []byte, family uint16, address []byte, number, name string, cookie []byte) []byte {
	dst = binary.BigEndian.AppendUint16(dst, family)
	dst = appendLengthBytes(dst, address)
	dst = appendLengthBytes(dst, []byte(number))
	dst = appendLengthBytes(dst, []byte(name))
	dst = appendLengthBytes(dst, cookie)
	return dst
}

func appendLengthBytes(dst, value []byte) []byte {
	dst = binary.BigEndian.AppendUint16(dst, uint16(len(value)))
	return append(dst, value...)
}
