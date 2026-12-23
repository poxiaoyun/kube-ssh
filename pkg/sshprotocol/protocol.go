// Package sshprotocol defines the connection-level SSH protocol seam and its
// shared operation lifecycle.
package sshprotocol

import (
	"path"
	"strings"

	cryptossh "golang.org/x/crypto/ssh"
)

// SSH channel type identifiers shared by connection protocol adapters.
const (
	ChannelSession        = "session"
	ChannelDirectTCPIP    = "direct-tcpip"
	ChannelForwardedTCPIP = "forwarded-tcpip"
	ChannelAgent          = "auth-agent@openssh.com"
	ChannelX11            = "x11"
)

// SSH request type identifiers shared by connection protocol adapters.
const (
	RequestShell              = "shell"
	RequestExec               = "exec"
	RequestSubsystem          = "subsystem"
	RequestEnvironment        = "env"
	RequestPTY                = "pty-req"
	RequestWindowChange       = "window-change"
	RequestSignal             = "signal"
	RequestBreak              = "break"
	RequestExitStatus         = "exit-status"
	RequestExitSignal         = "exit-signal"
	RequestTCPIPForward       = "tcpip-forward"
	RequestCancelTCPIPForward = "cancel-tcpip-forward"
	RequestAgentForward       = "auth-agent-req@openssh.com"
	RequestX11                = "x11-req"
	RequestKeepalive          = "keepalive@openssh.com"
	RequestNoMoreSessions     = "no-more-sessions@openssh.com"
)

// SubsystemSFTP is the standard SSH file-transfer subsystem name.
const SubsystemSFTP = "sftp"

// IsSCPCommand reports whether one exec request runs the SCP transfer protocol.
// The helper provides that protocol instead of the target's shell.
func IsSCPCommand(argv []string) bool {
	if len(argv) == 0 || path.Base(argv[0]) != "scp" {
		return false
	}
	for _, arg := range argv[1:] {
		if arg == "-t" || arg == "-f" || strings.HasPrefix(arg, "-t") || strings.HasPrefix(arg, "-f") {
			return true
		}
	}
	return false
}

// Standard environment variables managed by built-in forwarding handlers.
const (
	EnvironmentSSHAuthSock = "SSH_AUTH_SOCK"
	EnvironmentDisplay     = "DISPLAY"
	EnvironmentXAuthority  = "XAUTHORITY"
)

// ConnectionProtocol handles the complete protocol lifecycle of one SSH
// connection after authentication and target resolution.
type ConnectionProtocol interface {
	// HandleChannel handles one channel opened by the SSH client.
	HandleChannel(conn cryptossh.Conn, channel cryptossh.NewChannel)
	// HandleGlobalRequest handles one connection-scoped request from the SSH client.
	HandleGlobalRequest(conn cryptossh.Conn, request *cryptossh.Request) (bool, []byte)
	// Close releases all protocol state owned by the connection.
	Close()
}

// Operation describes one authorization unit observed by a connection
// protocol. Payloads and environment values are intentionally excluded.
type Operation struct {
	ChannelType     string
	RequestType     string
	Command         string
	Subsystem       string
	DestinationHost string
	DestinationPort uint32
	OriginHost      string
	OriginPort      uint32
	BindHost        string
	BindPort        uint32
}

// FinishOperation closes a started operation lifecycle. exitCode is the
// operation's process status when it has one; err reports the failure that
// ended it.
type FinishOperation func(exitCode int, err error)

// BeginOperationFunc authorizes an operation before its external effect and
// always returns a non-nil completion callback. The caller invokes it once
// with the wire-level result, including when authorization is denied.
type BeginOperationFunc func(operation Operation) (FinishOperation, error)
