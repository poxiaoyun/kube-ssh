package spdyrpc_test

import (
	"context"
	"errors"
	"net"
	"testing"
	"testing/synctest"

	"k8s.io/streaming/pkg/httpstream"
	"xiaoshiai.cn/kube-ssh/pkg/spdyrpc"
)

func TestIncomingStreamsDeliversLastStream(t *testing.T) {
	_, queue := newIncomingQueue(t)
	first := &incomingTestStream{}
	last := &incomingTestStream{}
	rejected := &incomingTestStream{}
	end := errors.New("last stream delivered")

	queue.Deliver(first, 1, nil)
	queue.Deliver(last, 2, end)
	queue.Deliver(rejected, 3, nil)
	for i, want := range []*incomingTestStream{first, last} {
		stream, info, err := queue.Accept(t.Context())
		if err != nil || stream.Stream != want || info != i+1 {
			t.Fatalf("Accept() = (%v, %d, %v), want stream %d", stream.Stream, info, err, i+1)
		}
	}
	if _, _, err := queue.Accept(t.Context()); !errors.Is(err, end) {
		t.Fatalf("Accept() error = %v, want %v", err, end)
	}
	if !rejected.reset {
		t.Fatal("stream delivered after the last stream was not reset")
	}
}

func TestIncomingStreamsStopResetsPending(t *testing.T) {
	_, queue := newIncomingQueue(t)
	accepted := &incomingTestStream{}
	pending := &incomingTestStream{}
	queue.Deliver(accepted, 1, nil)
	queue.Deliver(pending, 2, nil)
	if _, _, err := queue.Accept(t.Context()); err != nil {
		t.Fatal(err)
	}

	queue.Stop(context.Canceled)
	if !pending.reset || accepted.reset {
		t.Fatalf("reset pending = %v, reset accepted = %v", pending.reset, accepted.reset)
	}
	if _, _, err := queue.Accept(t.Context()); !errors.Is(err, context.Canceled) {
		t.Fatalf("Accept() error = %v, want context.Canceled", err)
	}
}

func TestIncomingStreamsWakesWaitingAccept(t *testing.T) {
	for _, reason := range []string{"listener stop", "accept cancellation", "connection closure"} {
		t.Run(reason, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				connection, queue := newIncomingQueue(t)
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				done := make(chan error, 1)
				go func() {
					_, _, err := queue.Accept(ctx)
					done <- err
				}()
				synctest.Wait()

				want := context.Canceled
				switch reason {
				case "listener stop":
					queue.Stop(want)
				case "accept cancellation":
					cancel()
				case "connection closure":
					want = spdyrpc.ErrConnectionClosed
					_ = connection.Close()
				}
				if err := <-done; !errors.Is(err, want) {
					t.Fatalf("Accept() error = %v, want %v", err, want)
				}
			})
		})
	}
}

func newIncomingQueue(t *testing.T) (*spdyrpc.Connection, *spdyrpc.IncomingStreams[int]) {
	t.Helper()
	transport, peer := net.Pipe()
	t.Cleanup(func() { _ = peer.Close() })
	connection, err := spdyrpc.NewClientConnection(t.Context(), transport)
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() {
		_ = connection.Serve()
		close(done)
	}()
	t.Cleanup(func() {
		_ = connection.Close()
		<-done
	})
	return connection, spdyrpc.NewIncomingStreams[int](connection)
}

type incomingTestStream struct {
	httpstream.Stream
	reset bool
}

func (s *incomingTestStream) Reset() error {
	s.reset = true
	return nil
}
