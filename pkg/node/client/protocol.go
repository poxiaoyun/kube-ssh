// Package nodeclient owns the shared gateway-to-node transport protocol,
// authentication options, request signing, and SPDY stream client used by both
// the Pod CRI transport and the Node host backend.
package nodeclient

const (
	// APIVersion is the node data-plane protocol version in request paths.
	APIVersion = "v1"

	// DefaultNodeStreamPort is the node data-plane HTTPS streaming port.
	DefaultNodeStreamPort = 10443
	// DefaultNodeMetricsPort is the node health and metrics port.
	DefaultNodeMetricsPort = 18080
	// DefaultNodeCAFile verifies the node serving certificate in the chart layout.
	DefaultNodeCAFile = "/etc/kube-ssh/node-tls/ca.crt"
)

const (
	// QueryCommand carries one argv element for exec requests.
	QueryCommand = "command"
	// QueryArgument carries one argv element for helper requests.
	QueryArgument = "arg"
	// QueryStdin requests stdin streaming.
	QueryStdin = "stdin"
	// QueryStdout requests stdout streaming.
	QueryStdout = "stdout"
	// QueryStderr requests stderr streaming.
	QueryStderr = "stderr"
	// QueryTTY requests a PTY.
	QueryTTY = "tty"
	// QueryPort selects the target port for port-forward requests.
	QueryPort = "port"
)
