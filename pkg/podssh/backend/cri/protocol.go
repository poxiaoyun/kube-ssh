package cri

const (
	// APIVersion is the node data-plane protocol version in request paths.
	APIVersion = "v1"

	// DefaultNodeStreamPort is the node data-plane HTTPS streaming port.
	DefaultNodeStreamPort = 10443
	// DefaultNodeMetricsPort is the node health and metrics port.
	DefaultNodeMetricsPort = 18080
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
	// QueryPort selects the Pod port for port-forward requests.
	QueryPort = "port"
)
