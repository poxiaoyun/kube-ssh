package helper_test

import (
	"context"
	"errors"
	"io"
	"testing"
)

type testHalfCloser struct {
	reader io.ReadCloser
	writer io.WriteCloser
}

func (s *testHalfCloser) Read(p []byte) (int, error)  { return s.reader.Read(p) }
func (s *testHalfCloser) Write(p []byte) (int, error) { return s.writer.Write(p) }
func (s *testHalfCloser) Close() error {
	return errors.Join(s.reader.Close(), s.writer.Close())
}
func (s *testHalfCloser) CloseWrite() error { return s.writer.Close() }

func readForwardedToEOF(t *testing.T, ctx context.Context, reader io.Reader, want string) {
	t.Helper()
	type result struct {
		data []byte
		err  error
	}
	done := make(chan result, 1)
	go func() {
		data, err := io.ReadAll(reader)
		done <- result{data: data, err: err}
	}()
	select {
	case got := <-done:
		if got.err != nil {
			t.Fatal(got.err)
		}
		if string(got.data) != want {
			t.Fatalf("read through EOF = %q, want %q", got.data, want)
		}
	case <-ctx.Done():
		t.Fatal("forwarded stream did not receive EOF")
	}
}
