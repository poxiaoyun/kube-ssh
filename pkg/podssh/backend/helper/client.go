package helper

import (
	"context"
	"errors"
	"fmt"
	"io"
	"sync"

	"k8s.io/streaming/pkg/httpstream"
	"xiaoshiai.cn/kube-ssh/pkg/spdyrpc"
	"xiaoshiai.cn/kube-ssh/pkg/x11"
	x11spdy "xiaoshiai.cn/kube-ssh/pkg/x11/spdy"
)

// ErrClientClosed indicates that an operation cannot continue because
// the helper connection has closed.
var ErrClientClosed = spdyrpc.ErrConnectionClosed

// Client owns a helper connection and its remote, agent, and X11 listeners.
// Construct it with NewClient so listeners share the connection's lifetime.
type Client struct {
	conn *spdyrpc.Connection

	remoteForward *remoteForwardClient
	agentForward  *agentForwardClient
	x11Forward    *x11spdy.Client
	closed        chan struct{}

	closeOnce sync.Once
}

// NewClient starts a helper client and takes ownership of stdin and stdout.
// Closing either stream must unblock its pending I/O.
func NewClient(ctx context.Context, stdin io.WriteCloser, stdout io.ReadCloser) (*Client, error) {
	client := &Client{closed: make(chan struct{})}
	client.remoteForward = newRemoteForwardClient(client)
	client.agentForward = newAgentForwardClient(client)

	stdioConn := newStdioConn(stdout, stdin)
	connection, err := spdyrpc.NewServerConnection(ctx, stdioConn)
	if err != nil {
		return nil, fmt.Errorf("create helper SPDY connection: %w", err)
	}
	client.conn = connection
	if err := connection.RegisterStreamHandler(streamTypeRemoteConnection, client.handleRemoteStream); err != nil {
		_ = connection.Close()
		return nil, err
	}
	if err := connection.RegisterStreamHandler(streamTypeAgentConnection, client.handleAgentStream); err != nil {
		_ = connection.Close()
		return nil, err
	}
	client.x11Forward, err = x11spdy.NewClient(connection)
	if err != nil {
		_ = connection.Close()
		return nil, err
	}
	go func() {
		_ = connection.Serve()
		_ = client.Close()
	}()
	return client, nil
}

// ListenRemote opens a target-side TCP listener; port zero requests an available port.
func (c *Client) ListenRemote(ctx context.Context, host string, port uint32) (*RemoteListener, error) {
	return c.remoteForward.Listen(ctx, host, port)
}

// ListenAgent opens the connection's target-side agent socket.
// A connection may have only one active agent listener.
func (c *Client) ListenAgent(ctx context.Context) (*AgentListener, error) {
	return c.agentForward.Listen(ctx)
}

// ListenX11 opens one X11 display listener through this helper connection.
func (c *Client) ListenX11(ctx context.Context, request x11.Request) (x11.Forward, error) {
	return c.x11Forward.Listen(ctx, request)
}

func (c *Client) call(ctx context.Context, method string, in any, out any) error {
	err := c.conn.Call(ctx, method, in, out)
	if err != nil {
		select {
		case <-c.closed:
			return ErrClientClosed
		default:
		}
		if errors.Is(err, io.EOF) || errors.Is(err, io.ErrClosedPipe) || errors.Is(err, spdyrpc.ErrConnectionClosed) {
			return ErrClientClosed
		}
		return err
	}
	return nil
}

// Close releases the connection, its listeners, and pending accepts. It is idempotent.
func (c *Client) Close() error {
	c.closeOnce.Do(func() {
		close(c.closed)
		_ = c.conn.Close()
		c.remoteForward.close()
		c.agentForward.close()
		c.x11Forward.Close()
	})
	return nil
}

func (c *Client) handleRemoteStream(stream httpstream.Stream) error {
	info, err := remoteConnectionInfo(stream.Headers())
	if err != nil {
		return err
	}
	c.remoteForward.dispatch(stream, info)
	return nil
}

func (c *Client) handleAgentStream(stream httpstream.Stream) error {
	c.agentForward.dispatch(stream)
	return nil
}
