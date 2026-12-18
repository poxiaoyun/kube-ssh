package helper

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strconv"

	protocol "xiaoshiai.cn/kube-ssh/extension-protocol"
	"xiaoshiai.cn/kube-ssh/pkg/ioproxy"
)

// RunDial connects one bidirectional stream to a TCP endpoint, preserving
// half-close in both directions. The stream's Close must unblock pending I/O.
func RunDial(ctx context.Context, host string, port uint, conn ioproxy.HalfCloser) error {
	tcpConn, err := dialTCP(ctx, host, uint64(port))
	if err != nil {
		return err
	}
	return ioproxy.Proxy(ctx, tcpConn, conn)
}

func dialTCP(ctx context.Context, host string, port uint64) (*net.TCPConn, error) {
	if host == "" {
		return nil, fmt.Errorf("host is required")
	}
	if port == 0 || port > 65535 {
		return nil, fmt.Errorf("port must be between 1 and 65535")
	}

	var dialer net.Dialer
	tcpConn, err := dialer.DialContext(ctx, "tcp", net.JoinHostPort(host, strconv.FormatUint(port, 10)))
	if err != nil {
		return nil, err
	}
	return tcpConn.(*net.TCPConn), nil
}

func runRawDial(ctx context.Context, args []string, conn ioproxy.HalfCloser) error {
	if len(args) != 2 {
		err := fmt.Errorf("dial requires a host and port")
		return errors.Join(err, protocol.WriteReply(conn, nil, err))
	}
	port, err := strconv.ParseUint(args[1], 10, 16)
	if err != nil {
		err := fmt.Errorf("invalid dial port: %w", err)
		return errors.Join(err, protocol.WriteReply(conn, nil, err))
	}
	tcpConn, err := dialTCP(ctx, args[0], port)
	if err != nil {
		return errors.Join(err, protocol.WriteReply(conn, nil, err))
	}
	defer tcpConn.Close()
	if err := protocol.WriteReply(conn, nil, nil); err != nil {
		return err
	}
	return ioproxy.Proxy(ctx, tcpConn, conn)
}
