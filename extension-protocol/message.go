package extensionprotocol

import (
	"fmt"
	"sort"
)

// Field tags used by the protocol.
const (
	tagRequestID       uint8 = 0x01
	tagSessionID       uint8 = 0x02
	tagChannelType     uint8 = 0x03
	tagRequestType     uint8 = 0x04
	tagParentChannelID uint8 = 0x05
	tagData            uint8 = 0x06
	tagPayload         uint8 = 0x07
	tagErrorCode       uint8 = 0x08
	tagErrorMessage    uint8 = 0x09
	tagExitCode        uint8 = 0x0A
	tagEnv             uint8 = 0x0B
)

func encodeMessage(message writeable) ([]byte, error) {
	var writer bytesWriter
	if err := message.Write(&writer); err != nil {
		return nil, err
	}
	return writer.Bytes(), nil
}

// ErrorCode is a stable extension protocol status code.
type ErrorCode uint16

// Protocol status codes.
const (
	ErrorOK                ErrorCode = 0x0000
	ErrorInvalidArgument   ErrorCode = 0x0001
	ErrorNotFound          ErrorCode = 0x0002
	ErrorPermissionDenied  ErrorCode = 0x0003
	ErrorResourceExhausted ErrorCode = 0x0004
	ErrorUnavailable       ErrorCode = 0x0005
	ErrorInternal          ErrorCode = 0x0006
	ErrorCancelled         ErrorCode = 0x0007
)

// String returns the protocol name of the error code.
func (c ErrorCode) String() string {
	switch c {
	case ErrorOK:
		return "OK"
	case ErrorInvalidArgument:
		return "INVALID_ARGUMENT"
	case ErrorNotFound:
		return "NOT_FOUND"
	case ErrorPermissionDenied:
		return "PERMISSION_DENIED"
	case ErrorResourceExhausted:
		return "RESOURCE_EXHAUSTED"
	case ErrorUnavailable:
		return "UNAVAILABLE"
	case ErrorInternal:
		return "INTERNAL"
	case ErrorCancelled:
		return "CANCELLED"
	default:
		return fmt.Sprintf("ERROR_0x%04X", uint16(c))
	}
}

// channelOpen asks the peer to create one channel.
type channelOpen struct {
	ChannelType     string
	SessionID       string
	ParentChannelID uint32
	Data            []byte
}

// channelOpenFailure rejects one channel open.
type channelOpenFailure struct {
	Code    ErrorCode
	Message string
}

// channelRequest starts one session or global request.
type channelRequest struct {
	RequestID   uint64
	RequestType string
	SessionID   string
	Payload     []byte
}

// channelSuccess accepts one request and optionally supplies a reply.
type channelSuccess struct {
	RequestID uint64
	Payload   []byte
	Env       map[string]string
}

// channelFailure rejects one request.
type channelFailure struct {
	RequestID uint64
	Code      ErrorCode
	Message   string
}

// channelExit reports the terminal status of one data channel.
type channelExit struct {
	ExitCode uint32
}

// sessionClose releases state owned by one SSH session.
type sessionClose struct {
	SessionID string
}

// Write encodes a channel open payload.
func (open channelOpen) Write(w *bytesWriter) error {
	if open.ChannelType == "" {
		return fmt.Errorf("%w: channel type is empty", errMalformed)
	}
	w.WriteStringField(tagChannelType, open.ChannelType)
	if open.SessionID != "" {
		w.WriteStringField(tagSessionID, open.SessionID)
	}
	if open.ParentChannelID != 0 {
		var value bytesWriter
		value.WriteUint32(open.ParentChannelID)
		w.WriteField(tagParentChannelID, value.Bytes())
	}
	if len(open.Data) > 0 {
		w.WriteField(tagData, open.Data)
	}
	return nil
}

// encodeChannelOpen encodes a channel open payload.
func encodeChannelOpen(open channelOpen) ([]byte, error) {
	return encodeMessage(open)
}

// decodeChannelOpen decodes a channel open payload.
func decodeChannelOpen(payload []byte) (channelOpen, error) {
	var open channelOpen
	err := readFields(payload, func(tag uint8, value []byte) error {
		switch tag {
		case tagChannelType:
			text, err := decodeString(value)
			open.ChannelType = text
			return err
		case tagSessionID:
			text, err := decodeString(value)
			open.SessionID = text
			return err
		case tagParentChannelID:
			parent, err := decodeU32(value)
			open.ParentChannelID = parent
			return err
		case tagData:
			open.Data = append([]byte(nil), value...)
		}
		return nil
	})
	if err != nil {
		return channelOpen{}, err
	}
	if open.ChannelType == "" {
		return channelOpen{}, fmt.Errorf("%w: channel type is empty", errMalformed)
	}
	return open, nil
}

// Write encodes a channel open failure payload.
func (failure channelOpenFailure) Write(w *bytesWriter) error {
	w.WriteField(tagErrorCode, encodeU16(uint16(failure.Code)))
	if failure.Message != "" {
		w.WriteStringField(tagErrorMessage, failure.Message)
	}
	return nil
}

// encodeChannelOpenFailure encodes a channel open failure payload.
func encodeChannelOpenFailure(failure channelOpenFailure) ([]byte, error) {
	return encodeMessage(failure)
}

// decodeChannelOpenFailure decodes a channel open failure payload.
func decodeChannelOpenFailure(payload []byte) (channelOpenFailure, error) {
	var failure channelOpenFailure
	err := readFields(payload, func(tag uint8, value []byte) error {
		switch tag {
		case tagErrorCode:
			code, err := decodeU16(value)
			failure.Code = ErrorCode(code)
			return err
		case tagErrorMessage:
			message, err := decodeString(value)
			failure.Message = message
			return err
		}
		return nil
	})
	return failure, err
}

// Write encodes a channel request payload.
func (request channelRequest) Write(w *bytesWriter) error {
	if request.RequestID == 0 {
		return fmt.Errorf("%w: request id is zero", errMalformed)
	}
	if request.RequestType == "" {
		return fmt.Errorf("%w: request type is empty", errMalformed)
	}
	w.WriteField(tagRequestID, encodeU64(request.RequestID))
	w.WriteStringField(tagRequestType, request.RequestType)
	if request.SessionID != "" {
		w.WriteStringField(tagSessionID, request.SessionID)
	}
	if len(request.Payload) > 0 {
		w.WriteField(tagPayload, request.Payload)
	}
	return nil
}

// encodeChannelRequest encodes a channel request payload.
func encodeChannelRequest(request channelRequest) ([]byte, error) {
	return encodeMessage(request)
}

// decodeChannelRequest decodes a channel request payload.
func decodeChannelRequest(payload []byte) (channelRequest, error) {
	var request channelRequest
	err := readFields(payload, func(tag uint8, value []byte) error {
		switch tag {
		case tagRequestID:
			id, err := decodeU64(value)
			request.RequestID = id
			return err
		case tagRequestType:
			text, err := decodeString(value)
			request.RequestType = text
			return err
		case tagSessionID:
			text, err := decodeString(value)
			request.SessionID = text
			return err
		case tagPayload:
			request.Payload = append([]byte(nil), value...)
		}
		return nil
	})
	if err != nil {
		return channelRequest{}, err
	}
	if request.RequestID == 0 || request.RequestType == "" {
		return channelRequest{}, fmt.Errorf("%w: request id or type is missing", errMalformed)
	}
	return request, nil
}

// Write encodes a channel success payload.
func (success channelSuccess) Write(w *bytesWriter) error {
	if success.RequestID == 0 {
		return fmt.Errorf("%w: request id is zero", errMalformed)
	}
	w.WriteField(tagRequestID, encodeU64(success.RequestID))
	if len(success.Payload) > 0 {
		w.WriteField(tagPayload, success.Payload)
	}
	keys := make([]string, 0, len(success.Env))
	for key := range success.Env {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	for _, key := range keys {
		var value bytesWriter
		value.WriteString(key)
		value.WriteString(success.Env[key])
		w.WriteField(tagEnv, value.Bytes())
	}
	return nil
}

// encodeChannelSuccess encodes a channel success payload.
func encodeChannelSuccess(success channelSuccess) ([]byte, error) {
	return encodeMessage(success)
}

// decodeChannelSuccess decodes a channel success payload.
func decodeChannelSuccess(payload []byte) (channelSuccess, error) {
	var success channelSuccess
	err := readFields(payload, func(tag uint8, value []byte) error {
		switch tag {
		case tagRequestID:
			id, err := decodeU64(value)
			success.RequestID = id
			return err
		case tagPayload:
			success.Payload = append([]byte(nil), value...)
		case tagEnv:
			name, envValue, err := decodeEnv(value)
			if err != nil {
				return err
			}
			if success.Env == nil {
				success.Env = make(map[string]string)
			}
			if _, exists := success.Env[name]; exists {
				return fmt.Errorf("%w: duplicate environment %q", errMalformed, name)
			}
			success.Env[name] = envValue
		}
		return nil
	})
	if err != nil {
		return channelSuccess{}, err
	}
	if success.RequestID == 0 {
		return channelSuccess{}, fmt.Errorf("%w: request id is zero", errMalformed)
	}
	return success, nil
}

// Write encodes a channel failure payload.
func (failure channelFailure) Write(w *bytesWriter) error {
	if failure.RequestID == 0 {
		return fmt.Errorf("%w: request id is zero", errMalformed)
	}
	w.WriteField(tagRequestID, encodeU64(failure.RequestID))
	w.WriteField(tagErrorCode, encodeU16(uint16(failure.Code)))
	if failure.Message != "" {
		w.WriteStringField(tagErrorMessage, failure.Message)
	}
	return nil
}

// encodeChannelFailure encodes a channel failure payload.
func encodeChannelFailure(failure channelFailure) ([]byte, error) {
	return encodeMessage(failure)
}

// decodeChannelFailure decodes a channel failure payload.
func decodeChannelFailure(payload []byte) (channelFailure, error) {
	var failure channelFailure
	err := readFields(payload, func(tag uint8, value []byte) error {
		switch tag {
		case tagRequestID:
			id, err := decodeU64(value)
			failure.RequestID = id
			return err
		case tagErrorCode:
			code, err := decodeU16(value)
			failure.Code = ErrorCode(code)
			return err
		case tagErrorMessage:
			message, err := decodeString(value)
			failure.Message = message
			return err
		}
		return nil
	})
	if err != nil {
		return channelFailure{}, err
	}
	if failure.RequestID == 0 {
		return channelFailure{}, fmt.Errorf("%w: request id is zero", errMalformed)
	}
	return failure, nil
}

// Write encodes a channel exit payload.
func (exit channelExit) Write(w *bytesWriter) error {
	w.WriteField(tagExitCode, encodeU32(exit.ExitCode))
	return nil
}

// encodeChannelExit encodes a channel exit payload.
func encodeChannelExit(exit channelExit) ([]byte, error) {
	return encodeMessage(exit)
}

// decodeChannelExit decodes a channel exit payload.
func decodeChannelExit(payload []byte) (channelExit, error) {
	var exit channelExit
	err := readFields(payload, func(tag uint8, value []byte) error {
		if tag == tagExitCode {
			code, err := decodeU32(value)
			exit.ExitCode = code
			return err
		}
		return nil
	})
	return exit, err
}

// Write encodes a session close payload.
func (closeEvent sessionClose) Write(w *bytesWriter) error {
	if closeEvent.SessionID == "" {
		return fmt.Errorf("%w: session id is empty", errMalformed)
	}
	w.WriteStringField(tagSessionID, closeEvent.SessionID)
	return nil
}

// encodeSessionClose encodes a session close payload.
func encodeSessionClose(closeEvent sessionClose) ([]byte, error) {
	return encodeMessage(closeEvent)
}

// decodeSessionClose decodes a session close payload.
func decodeSessionClose(payload []byte) (sessionClose, error) {
	var close sessionClose
	err := readFields(payload, func(tag uint8, value []byte) error {
		if tag == tagSessionID {
			sessionID, err := decodeString(value)
			close.SessionID = sessionID
			return err
		}
		return nil
	})
	if err != nil {
		return sessionClose{}, err
	}
	if close.SessionID == "" {
		return sessionClose{}, fmt.Errorf("%w: session id is empty", errMalformed)
	}
	return close, nil
}

func readFields(payload []byte, handle func(tag uint8, value []byte) error) error {
	decoder := newBytesReader(payload)
	for decoder.Remaining() > 0 {
		tag, value, err := decoder.ReadField()
		if err != nil {
			return err
		}
		if err := handle(tag, value); err != nil {
			return err
		}
	}
	return nil
}

func decodeString(value []byte) (string, error) {
	decoder := newBytesReader(value)
	text, err := decoder.ReadString()
	if err != nil {
		return "", err
	}
	if decoder.Remaining() != 0 {
		return "", fmt.Errorf("%w: trailing string bytes", errMalformed)
	}
	return text, nil
}

func decodeEnv(value []byte) (string, string, error) {
	decoder := newBytesReader(value)
	name, err := decoder.ReadString()
	if err != nil {
		return "", "", err
	}
	envValue, err := decoder.ReadString()
	if err != nil {
		return "", "", err
	}
	if decoder.Remaining() != 0 {
		return "", "", fmt.Errorf("%w: trailing environment bytes", errMalformed)
	}
	if name == "" {
		return "", "", fmt.Errorf("%w: environment name is empty", errMalformed)
	}
	return name, envValue, nil
}

func decodeU16(value []byte) (uint16, error) {
	decoder := newBytesReader(value)
	number, err := decoder.ReadUint16()
	if err != nil {
		return 0, err
	}
	if decoder.Remaining() != 0 {
		return 0, fmt.Errorf("%w: trailing uint16 bytes", errMalformed)
	}
	return number, nil
}

func decodeU32(value []byte) (uint32, error) {
	decoder := newBytesReader(value)
	number, err := decoder.ReadUint32()
	if err != nil {
		return 0, err
	}
	if decoder.Remaining() != 0 {
		return 0, fmt.Errorf("%w: trailing uint32 bytes", errMalformed)
	}
	return number, nil
}

func decodeU64(value []byte) (uint64, error) {
	decoder := newBytesReader(value)
	number, err := decoder.ReadUint64()
	if err != nil {
		return 0, err
	}
	if decoder.Remaining() != 0 {
		return 0, fmt.Errorf("%w: trailing uint64 bytes", errMalformed)
	}
	return number, nil
}

func encodeU16(value uint16) []byte {
	var encoder bytesWriter
	encoder.WriteUint16(value)
	return encoder.Bytes()
}

func encodeU32(value uint32) []byte {
	var encoder bytesWriter
	encoder.WriteUint32(value)
	return encoder.Bytes()
}

func encodeU64(value uint64) []byte {
	var encoder bytesWriter
	encoder.WriteUint64(value)
	return encoder.Bytes()
}
