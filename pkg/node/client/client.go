package nodeclient

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/tools/portforward"
	"k8s.io/client-go/tools/remotecommand"
	"k8s.io/client-go/transport/spdy"
	"k8s.io/streaming/pkg/httpstream"
	"xiaoshiai.cn/kube-ssh/pkg/backend"
	"xiaoshiai.cn/kube-ssh/pkg/ioproxy"
)

// Options configures the gateway-to-node endpoint, TLS verification, and
// authentication mode.
type Options struct {
	// Port is the node data-plane HTTPS streaming port. Zero defaults to DefaultNodeStreamPort.
	Port int `json:"port,omitempty"`
	// ServerName is the TLS server name verified against the node certificate.
	ServerName string `json:"serverName,omitempty"`
	// CAFile is the PEM CA bundle verifying the node certificate. Empty defaults to DefaultNodeCAFile.
	CAFile string `json:"caFile,omitempty"`
	// Auth selects how the gateway authenticates to kube-ssh-node.
	Auth AuthOptions `json:"auth,omitzero"`
}

// Client dials authenticated SPDY exec, helper, and port-forward streams on
// kube-ssh-node instances.
type Client struct {
	options Options
	signer  *requestSigner
}

// New validates options and builds a gateway-to-node stream client.
func New(options Options) (*Client, error) {
	if options.Port == 0 {
		options.Port = DefaultNodeStreamPort
	}
	if options.Port < 1 || options.Port > 65535 {
		return nil, fmt.Errorf("node port %d is invalid", options.Port)
	}
	if options.ServerName == "" {
		return nil, fmt.Errorf("node server name is required")
	}
	if options.CAFile == "" {
		options.CAFile = DefaultNodeCAFile
	}
	options.Auth = options.Auth.WithDefaults()
	if err := options.Auth.ValidateGateway(); err != nil {
		return nil, err
	}
	client := &Client{options: options}
	switch options.Auth.Mode {
	case AuthModeOIDC, AuthModeKubernetes:
		if _, err := os.Stat(options.Auth.OIDC.TokenFile); err != nil {
			return nil, fmt.Errorf("read node auth token file: %w", err)
		}
	case AuthModeSigned:
		signer, err := newRequestSigner(options.Auth.Signed)
		if err != nil {
			return nil, err
		}
		client.signer = signer
	}
	return client, nil
}

// Endpoint builds an HTTPS URL for hostIP with path /<APIVersion>/<segments...>.
func (c *Client) Endpoint(hostIP string, segments ...string) *url.URL {
	parts := make([]string, 0, len(segments)+2)
	parts = append(parts, "", APIVersion)
	parts = append(parts, segments...)
	return &url.URL{
		Scheme: "https",
		Host:   net.JoinHostPort(hostIP, strconv.Itoa(c.options.Port)),
		Path:   strings.Join(parts, "/"),
	}
}

// RESTConfig returns a rest.Config configured with node TLS verification and
// gateway authentication for endpoint.
func (c *Client) RESTConfig(endpoint *url.URL) *rest.Config {
	config := &rest.Config{
		Host: endpoint.Scheme + "://" + endpoint.Host,
		TLSClientConfig: rest.TLSClientConfig{
			CAFile: c.options.CAFile, ServerName: c.options.ServerName,
		},
	}
	switch c.options.Auth.Mode {
	case AuthModeOIDC, AuthModeKubernetes:
		config.BearerTokenFile = c.options.Auth.OIDC.TokenFile
	case AuthModeSigned:
		config.WrapTransport = c.signer.wrapTransport
	}
	return config
}

// ExecStreamOptions describes stdio and terminal parameters for StreamExec.
type ExecStreamOptions struct {
	// Stdin carries client input to the remote process when non-nil.
	Stdin io.Reader
	// Stdout receives remote process output when non-nil.
	Stdout io.Writer
	// Stderr receives remote stderr when TTY is false and Stderr is non-nil.
	Stderr io.Writer
	// TTY enables interactive PTY mode on the remote process.
	TTY bool
	// TerminalSizeQueue delivers PTY resize events when TTY is true.
	TerminalSizeQueue backend.TerminalSizeQueue
}

// StreamExec opens an authenticated SPDY exec stream against endpoint and
// returns the remote process exit status or a transport error.
func (c *Client) StreamExec(ctx context.Context, endpoint *url.URL, opts ExecStreamOptions) (int, error) {
	executor, err := remotecommand.NewSPDYExecutor(c.RESTConfig(endpoint), http.MethodPost, endpoint)
	if err != nil {
		return 1, fmt.Errorf("create node executor: %w", err)
	}
	streamOptions := remotecommand.StreamOptions{Stdin: opts.Stdin, Stdout: opts.Stdout, Tty: opts.TTY}
	if !opts.TTY {
		streamOptions.Stderr = opts.Stderr
	}
	if opts.TerminalSizeQueue != nil {
		streamOptions.TerminalSizeQueue = terminalSizeQueue{opts.TerminalSizeQueue}
	}
	if err := executor.StreamWithContext(ctx, streamOptions); err != nil {
		var exitError interface{ ExitStatus() int }
		if errors.As(err, &exitError) {
			return exitError.ExitStatus(), nil
		}
		return 1, fmt.Errorf("node exec stream: %w", err)
	}
	return 0, nil
}

// PortForward opens an authenticated SPDY port-forward stream against endpoint
// for port.
func (c *Client) PortForward(ctx context.Context, endpoint *url.URL, port uint32) (ioproxy.HalfCloser, error) {
	config := c.RESTConfig(endpoint)
	roundTripper, upgrader, err := spdy.RoundTripperFor(config)
	if err != nil {
		return nil, fmt.Errorf("create node port-forward transport: %w", err)
	}
	httpRequest, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint.String(), nil)
	if err != nil {
		return nil, fmt.Errorf("create node port-forward request: %w", err)
	}
	conn, protocol, err := spdy.NegotiateStreaming(upgrader, &http.Client{Transport: roundTripper}, httpRequest, portforward.PortForwardProtocolV1Name)
	if err != nil {
		return nil, fmt.Errorf("dial node port-forward: %w", err)
	}
	if protocol != portforward.PortForwardProtocolV1Name {
		_ = conn.Close()
		return nil, fmt.Errorf("dial node port-forward: unexpected protocol %q", protocol)
	}
	headers := http.Header{}
	headers.Set(corev1.StreamType, corev1.StreamTypeError)
	headers.Set(corev1.PortHeader, strconv.FormatUint(uint64(port), 10))
	headers.Set(corev1.PortForwardRequestIDHeader, "0")
	errorStream, err := conn.CreateStream(headers)
	if err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("create node port-forward error stream: %w", err)
	}
	_ = errorStream.Close()
	result := make(chan error, 1)
	go func() {
		message, readErr := io.ReadAll(errorStream)
		if readErr != nil {
			result <- fmt.Errorf("read node port-forward error: %w", readErr)
		} else if len(message) != 0 {
			result <- fmt.Errorf("node port-forward: %s", strings.TrimSpace(string(message)))
		} else {
			result <- nil
		}
	}()
	headers.Set(corev1.StreamType, corev1.StreamTypeData)
	dataStream, err := conn.CreateStream(headers)
	if err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("create node port-forward data stream: %w", err)
	}
	return &forwardStream{conn: conn, data: dataStream, result: result}, nil
}

type terminalSizeQueue struct {
	backend.TerminalSizeQueue
}

func (q terminalSizeQueue) Next() *remotecommand.TerminalSize {
	size := q.TerminalSizeQueue.Next()
	if size == nil {
		return nil
	}
	return &remotecommand.TerminalSize{Width: size.Width, Height: size.Height}
}

type forwardStream struct {
	conn   httpstream.Connection
	data   httpstream.Stream
	result <-chan error
	wait   sync.Once
	err    error
}

func (s *forwardStream) Read(p []byte) (int, error)  { return s.data.Read(p) }
func (s *forwardStream) Write(p []byte) (int, error) { return s.data.Write(p) }
func (s *forwardStream) CloseWrite() error           { return s.data.Close() }
func (s *forwardStream) Wait() error {
	s.wait.Do(func() {
		_ = s.data.Reset()
		s.err = <-s.result
	})
	return s.err
}
func (s *forwardStream) Close() error {
	return s.conn.Close()
}
