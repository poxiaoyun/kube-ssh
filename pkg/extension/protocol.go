// Package extension implements gateway-side extension helpers: built-in names,
// binary channel payloads, extension root resolution, and security guardrails.
// The extension wire protocol and client/server live in
// xiaoshiai.cn/kube-ssh/extension-protocol.
package extension

import (
	"encoding/binary"
	"errors"
	"fmt"
)

// errMalformedPayload reports a built-in channel payload that violates its
// encoding.
var errMalformedPayload = errors.New("malformed built-in extension payload")

// Extension entry kinds corresponding to subdirectories under each extension root.
const (
	KindRequests   = "requests"
	KindSubsystems = "subsystems"
	KindChannels   = "channels"
)

// Built-in extension entries are implemented by the helper itself. The
// gateway invokes them only for the matching built-in SSH capability.
const (
	BuiltinKind = "builtins"
	BuiltinCore = "core"

	BuiltinSFTP  = "sftp"
	BuiltinSCP   = "scp"
	BuiltinDial  = "dial"
	BuiltinAgent = "auth-agent-req@openssh.com"

	BuiltinTCPIPForward       = "tcpip-forward"
	BuiltinCancelTCPIPForward = "cancel-tcpip-forward"

	BuiltinAgentChannel          = "auth-agent@openssh.com"
	BuiltinForwardedTCPIPChannel = "forwarded-tcpip"
)

// DialRequest is the binary data carried by one built-in dial channel.
type DialRequest struct {
	Host string
	Port uint32
}

// EncodeDialRequest encodes one built-in dial request.
func EncodeDialRequest(request DialRequest) []byte {
	data := binary.AppendUvarint(nil, uint64(len(request.Host)))
	data = append(data, request.Host...)
	return binary.BigEndian.AppendUint32(data, request.Port)
}

// DecodeDialRequest decodes one built-in dial request.
func DecodeDialRequest(data []byte) (DialRequest, error) {
	reader := payloadReader{data: data}
	host, err := reader.String()
	if err != nil {
		return DialRequest{}, err
	}
	port, err := reader.Uint32()
	if err != nil {
		return DialRequest{}, err
	}
	return DialRequest{Host: host, Port: port}, nil
}

// EncodeCommand encodes an SSH exec argv for an SCP channel.
func EncodeCommand(argv []string) []byte {
	data := binary.BigEndian.AppendUint16(nil, uint16(len(argv)))
	for _, arg := range argv {
		data = binary.AppendUvarint(data, uint64(len(arg)))
		data = append(data, arg...)
	}
	return data
}

// DecodeCommand decodes an SSH exec argv for an SCP channel.
func DecodeCommand(data []byte) ([]string, error) {
	reader := payloadReader{data: data}
	count, err := reader.Uint16()
	if err != nil {
		return nil, err
	}
	argv := make([]string, 0, count)
	for range count {
		arg, err := reader.String()
		if err != nil {
			return nil, err
		}
		argv = append(argv, arg)
	}
	return argv, nil
}

type payloadReader struct {
	data []byte
	off  int
}

func (r *payloadReader) Remaining() int {
	return len(r.data) - r.off
}

func (r *payloadReader) Uint16() (uint16, error) {
	if r.Remaining() < 2 {
		return 0, fmt.Errorf("%w: uint16 requires 2 bytes", errMalformedPayload)
	}
	value := binary.BigEndian.Uint16(r.data[r.off:])
	r.off += 2
	return value, nil
}

func (r *payloadReader) Uint32() (uint32, error) {
	if r.Remaining() < 4 {
		return 0, fmt.Errorf("%w: uint32 requires 4 bytes", errMalformedPayload)
	}
	value := binary.BigEndian.Uint32(r.data[r.off:])
	r.off += 4
	return value, nil
}

func (r *payloadReader) String() (string, error) {
	length, n := binary.Uvarint(r.data[r.off:])
	if n <= 0 {
		return "", fmt.Errorf("%w: invalid string length", errMalformedPayload)
	}
	r.off += n
	if length > uint64(r.Remaining()) {
		return "", fmt.Errorf("%w: string length %d exceeds remaining %d", errMalformedPayload, length, r.Remaining())
	}
	value := string(r.data[r.off : r.off+int(length)])
	r.off += int(length)
	return value, nil
}
