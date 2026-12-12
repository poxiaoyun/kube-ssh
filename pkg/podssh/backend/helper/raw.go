package helper

import (
	"context"
	"errors"
	"fmt"
	"io"
)

// RunRawCommand serves one SFTP, SCP, or TCP dial invocation over the supplied
// stdio. Closing stdin and stdout must unblock pending I/O on cancellation.
func RunRawCommand(ctx context.Context, command string, args []string, stdin io.ReadCloser, stdout io.WriteCloser) error {
	stream := rawStdio{stdin: stdin, stdout: stdout}
	switch command {
	case CommandSFTP:
		if len(args) != 0 {
			return fmt.Errorf("sftp takes no arguments")
		}
		return RunSFTP(ctx, stream)
	case CommandSCP:
		stop := context.AfterFunc(ctx, func() { _ = stream.Close() })
		defer stop()
		return RunSCP(ctx, args, stream)
	case CommandDial:
		return runRawDial(ctx, args, stream)
	default:
		return fmt.Errorf("unsupported raw helper command: %s", command)
	}
}

type rawStdio struct {
	stdin  io.ReadCloser
	stdout io.WriteCloser
}

func (s rawStdio) Read(buf []byte) (int, error)  { return s.stdin.Read(buf) }
func (s rawStdio) Write(buf []byte) (int, error) { return s.stdout.Write(buf) }
func (s rawStdio) CloseWrite() error             { return s.stdout.Close() }
func (s rawStdio) Close() error                  { return errors.Join(s.stdin.Close(), s.stdout.Close()) }
