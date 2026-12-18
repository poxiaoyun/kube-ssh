package helper

import (
	"context"
	"io"

	"github.com/pkg/sftp"
)

// RunSFTP serves SFTP over one bidirectional stream. The stream's Close method
// must unblock pending I/O so context cancellation can stop the server.
func RunSFTP(ctx context.Context, conn io.ReadWriteCloser) error {
	stopOnContext := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stopOnContext()
	server, err := sftp.NewServer(conn)
	if err != nil {
		return err
	}
	return server.Serve()
}
