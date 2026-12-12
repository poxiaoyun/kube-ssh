// Package podssh implements SSH operations for Pod targets without a target-side sshd.
package podssh

import (
	"context"
	"fmt"
	"sync"
	"sync/atomic"

	cryptossh "golang.org/x/crypto/ssh"
	"xiaoshiai.cn/kube-ssh/pkg/metrics"
	"xiaoshiai.cn/kube-ssh/pkg/podssh/backend"
	"xiaoshiai.cn/kube-ssh/pkg/sshprotocol"
	"xiaoshiai.cn/kube-ssh/pkg/target"
)

// Protocol terminates SSH protocol messages and executes accepted operations
// through the Pod backend.
type Protocol struct {
	ctx            context.Context
	target         *target.Target
	backend        backend.Backend
	begin          sshprotocol.BeginOperationFunc
	metrics        metrics.StreamRecorder
	defaultShell   string
	envAllowed     func(key string) bool
	extensions     *extensionManager
	nextSession    atomic.Uint64
	remoteMu       sync.Mutex
	remoteForwards map[string]remoteForwardState
}

// NewProtocol creates a Pod SSH adapter for one authenticated connection.
func NewProtocol(
	ctx context.Context,
	tgt *target.Target,
	operationBackend backend.Backend,
	begin sshprotocol.BeginOperationFunc,
	recorder metrics.StreamRecorder,
	defaultShell string,
	envAllowed func(key string) bool,
	extensionOptions ExtensionOptions,
) *Protocol {
	return &Protocol{
		ctx:            ctx,
		target:         tgt,
		backend:        operationBackend,
		begin:          begin,
		metrics:        recorder,
		defaultShell:   defaultShell,
		envAllowed:     envAllowed,
		remoteForwards: make(map[string]remoteForwardState),
		extensions:     newExtensionManager(ctx, tgt, operationBackend, recorder, extensionOptions),
	}
}

// HandleChannel accepts supported Pod SSH channels and rejects all others.
func (p *Protocol) HandleChannel(conn cryptossh.Conn, channel cryptossh.NewChannel) {
	switch channel.ChannelType() {
	case sshprotocol.ChannelSession:
		p.handleSessionChannel(conn, channel)
	case sshprotocol.ChannelDirectTCPIP:
		p.handleDirectTCPIP(conn, channel)
	default:
		p.handleExtensionChannel(conn, channel)
	}
}

// HandleGlobalRequest executes supported Pod SSH global requests.
func (p *Protocol) HandleGlobalRequest(conn cryptossh.Conn, request *cryptossh.Request) (bool, []byte) {
	switch request.Type {
	case sshprotocol.RequestTCPIPForward:
		return p.handleTCPIPForward(conn, request)
	case sshprotocol.RequestCancelTCPIPForward:
		return p.handleCancelTCPIPForward(conn, request)
	case sshprotocol.RequestKeepalive, sshprotocol.RequestNoMoreSessions:
		return true, nil
	default:
		return false, nil
	}
}

// Close releases all remote forwards owned by the connection.
func (p *Protocol) Close() {
	p.extensions.Close()
	p.closeRemoteForwards()
}

func (p *Protocol) newSessionID() string {
	return fmt.Sprintf("s-%d", p.nextSession.Add(1))
}
