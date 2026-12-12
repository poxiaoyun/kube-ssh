package helper

import (
	"context"
	"fmt"
	"net"
	"strconv"

	"xiaoshiai.cn/kube-ssh/pkg/ioproxy"
)

// RunDial connects one bidirectional stream to a TCP endpoint, preserving
// half-close in both directions. The stream's Close must unblock pending I/O.
func RunDial(ctx context.Context, host string, port uint, conn ioproxy.HalfCloser) error {
	if host == "" {
		return fmt.Errorf("host is required")
	}
	if port == 0 || port > 65535 {
		return fmt.Errorf("port must be between 1 and 65535")
	}

	var dialer net.Dialer
	tcpConn, err := dialer.DialContext(ctx, "tcp", net.JoinHostPort(host, strconv.FormatUint(uint64(port), 10)))
	if err != nil {
		return err
	}
	return ioproxy.Proxy(ctx, tcpConn.(*net.TCPConn), conn)
}
