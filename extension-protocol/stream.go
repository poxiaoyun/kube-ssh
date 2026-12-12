package extensionprotocol

import (
	"errors"
	"io"
	"sync"
)

type stdioConn struct {
	io.ReadCloser
	io.WriteCloser
	closeOnce sync.Once
	closeErr  error
}

// NewStdioConn joins the read and write directions of exec stdio. Closing it
// closes both streams and unblocks their pending I/O.
func NewStdioConn(stdin io.ReadCloser, stdout io.WriteCloser) io.ReadWriteCloser {
	return &stdioConn{ReadCloser: stdin, WriteCloser: stdout}
}

func (c *stdioConn) Close() error {
	c.closeOnce.Do(func() { c.closeErr = errors.Join(c.ReadCloser.Close(), c.WriteCloser.Close()) })
	return c.closeErr
}
