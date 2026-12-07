package spdyrpc

import (
	"context"
	"sync"

	"k8s.io/streaming/pkg/httpstream"
)

// IncomingStreams hands off peer streams and their metadata for one remote
// listener. Construct it with NewIncomingStreams and stop it when the listener
// ends.
type IncomingStreams[T any] struct {
	connectionClosed <-chan struct{}

	mu      sync.Mutex
	pending []incomingStream[T]
	endErr  error
	wakeup  chan struct{}
}

type incomingStream[T any] struct {
	stream httpstream.Stream
	info   T
}

// NewIncomingStreams creates an empty queue for one listener on connection.
func NewIncomingStreams[T any](connection *Connection) *IncomingStreams[T] {
	return &IncomingStreams[T]{connectionClosed: connection.Closed()}
}

// Deliver takes ownership of stream. A non-nil endErr admits this stream as
// the last one and ends acceptance with endErr after the queue drains.
// Streams delivered after acceptance ends are reset.
func (q *IncomingStreams[T]) Deliver(stream httpstream.Stream, info T, endErr error) {
	q.mu.Lock()
	if q.endErr != nil {
		q.mu.Unlock()
		_ = stream.Reset()
		return
	}
	select {
	case <-q.connectionClosed:
		q.mu.Unlock()
		_ = stream.Reset()
		return
	default:
	}
	q.pending = append(q.pending, incomingStream[T]{stream: stream, info: info})
	q.endErr = endErr
	q.wake()
	q.mu.Unlock()
}

// Accept hands ownership of the next stream to the caller. When the queue is
// empty it waits for delivery, context cancellation, or connection closure.
func (q *IncomingStreams[T]) Accept(ctx context.Context) (HalfCloseStream, T, error) {
	var zero T
	for {
		q.mu.Lock()
		if len(q.pending) != 0 {
			next := q.pending[0]
			copy(q.pending, q.pending[1:])
			clear(q.pending[len(q.pending)-1:])
			q.pending = q.pending[:len(q.pending)-1]
			q.mu.Unlock()
			return HalfCloseStream{Stream: next.stream}, next.info, nil
		}
		if err := ctx.Err(); err != nil {
			q.mu.Unlock()
			return HalfCloseStream{}, zero, err
		}
		if err := q.endErr; err != nil {
			q.mu.Unlock()
			return HalfCloseStream{}, zero, err
		}
		if q.wakeup == nil {
			q.wakeup = make(chan struct{})
		}
		wakeup := q.wakeup
		q.mu.Unlock()

		select {
		case <-wakeup:
		case <-ctx.Done():
			return HalfCloseStream{}, zero, ctx.Err()
		case <-q.connectionClosed:
			return HalfCloseStream{}, zero, ErrConnectionClosed
		}
	}
}

// Stop ends acceptance and resets streams still in the queue. Already
// accepted streams belong to their callers. The first terminal error wins,
// and err must be non-nil.
func (q *IncomingStreams[T]) Stop(err error) {
	q.mu.Lock()
	if q.endErr == nil {
		q.endErr = err
	}
	pending := q.pending
	q.pending = nil
	q.wake()
	q.mu.Unlock()
	for _, next := range pending {
		_ = next.stream.Reset()
	}
}

func (q *IncomingStreams[T]) wake() {
	if q.wakeup != nil {
		close(q.wakeup)
		q.wakeup = nil
	}
}
