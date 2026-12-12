package podssh

import (
	"context"
	"io"
	"sync"

	"xiaoshiai.cn/kube-ssh/pkg/podssh/backend"
)

// helperProcess adapts a streaming exec to asynchronous duplex stdio.
type helperProcess struct {
	stdin  *io.PipeWriter
	stdout *io.PipeReader
	cancel context.CancelFunc
	close  func()
	done   chan struct{}
	code   int
	err    error
}

// startHelper starts one helper exec and returns its stdio. The caller supplies
// the stderr sink and closes the process when it ends the operation.
func startHelper(ctx context.Context, b backend.Backend, req backend.HelperExecRequest) *helperProcess {
	ctx, cancel := context.WithCancel(ctx)
	stdin, input := io.Pipe()
	output, stdout := io.Pipe()
	process := &helperProcess{stdin: input, stdout: output, cancel: cancel, done: make(chan struct{})}
	process.close = sync.OnceFunc(func() {
		err := context.Cause(ctx)
		_ = input.CloseWithError(err)
		_ = stdout.CloseWithError(err)
	})
	req.Stdin = stdin
	req.Stdout = stdout
	stop := context.AfterFunc(ctx, process.close)
	go func() {
		process.code, process.err = b.ExecHelper(ctx, req)
		stop()
		process.close()
		close(process.done)
	}()
	return process
}

func (p *helperProcess) Read(buf []byte) (int, error)  { return p.stdout.Read(buf) }
func (p *helperProcess) Write(buf []byte) (int, error) { return p.stdin.Write(buf) }
func (p *helperProcess) CloseWrite() error             { return p.stdin.Close() }

// Close ends the process and releases both pipes. It implements io.Closer.
func (p *helperProcess) Close() error {
	p.cancel()
	p.close()
	return nil
}

func (p *helperProcess) Wait() (int, error) {
	<-p.done
	return p.code, p.err
}
