package spdyrpc

import (
	"context"
	"net/http"
	"time"

	"github.com/moby/spdystream"
	"k8s.io/streaming/pkg/httpstream"
	"xiaoshiai.cn/kube-ssh/pkg/ioproxy"
)

const defaultCreateStreamResponseTimeout = 30 * time.Second

// HalfCloseStream adapts a SPDY stream to a bidirectional byte stream with
// separate shutdown for writes and for the whole stream.
type HalfCloseStream struct {
	// Stream is the SPDY stream owned by the caller.
	httpstream.Stream
}

// CloseWrite sends FIN and preserves the read side.
func (s HalfCloseStream) CloseWrite() error { return s.Stream.Close() }

// Close resets the stream and releases both directions.
func (s HalfCloseStream) Close() error { return s.Stream.Reset() }

// CreateStream creates a stream and waits for the peer reply.
func (s *Connection) CreateStream(headers http.Header) (httpstream.Stream, error) {
	stream, err := s.spdyConn.CreateStream(headers, nil, false)
	if err != nil {
		return nil, err
	}
	if err := stream.WaitTimeout(s.createStreamResponseTimeout); err != nil {
		return nil, err
	}
	return stream, nil
}

// ForwardStream takes ownership of local and starts forwarding it to the
// peer with the supplied headers. The headers must remain immutable.
// An error means the connection could not start the work. Stream errors
// release local independently of the other streams on the connection.
func (s *Connection) ForwardStream(local ioproxy.HalfCloser, headers http.Header) error {
	err := s.Go(func(ctx context.Context) error {
		remote, err := s.CreateStream(headers)
		if err != nil {
			_ = local.Close()
			return nil
		}
		_ = ioproxy.Proxy(ctx, local, HalfCloseStream{Stream: remote})
		return nil
	})
	if err != nil {
		_ = local.Close()
	}
	return err
}

func (s *Connection) newSPDYStream(stream *spdystream.Stream) {
	streamType := stream.Headers().
		Get(StreamTypeHeader)
	switch streamType {
	case StreamTypeControl:
		s.handleRPCStream(stream)
	default:
		s.handleDataStream(streamType, stream)
	}
}

func (s *Connection) handleRPCStream(stream *spdystream.Stream) {
	if !s.beginWork() {
		_ = stream.Reset()
		return
	}
	if err := stream.SendReply(http.Header{}, false); err != nil {
		_ = stream.Reset()
		s.work.Done()
		return
	}
	go s.serveRPC(stream)
}

func (s *Connection) handleDataStream(streamType string, stream *spdystream.Stream) {
	s.streamMu.RLock()
	handler := s.streamHandlers[streamType]
	s.streamMu.RUnlock()
	if handler == nil {
		_ = stream.Reset()
		return
	}
	if err := stream.SendReply(http.Header{}, false); err != nil {
		_ = stream.Reset()
		return
	}
	if err := handler(stream); err != nil {
		_ = stream.Reset()
	}
}
