// Package podssh implements SSH operations for Pod targets without a target-side sshd.
package podssh

import (
	"context"
	"sync"

	cryptossh "golang.org/x/crypto/ssh"
	"xiaoshiai.cn/kube-ssh/pkg/metrics"
	"xiaoshiai.cn/kube-ssh/pkg/podssh/backend"
	"xiaoshiai.cn/kube-ssh/pkg/sshprotocol"
	"xiaoshiai.cn/kube-ssh/pkg/target"
)

// Protocol terminates SSH protocol messages and executes accepted operations
// through the Pod backend.
type Protocol struct {
	ctx              context.Context
	cancel           context.CancelFunc
	target           *target.Target
	backend          backend.Backend
	begin            sshprotocol.BeginOperationFunc
	metrics          metrics.StreamRecorder
	defaultShell     string
	envAllowed       func(key string) bool
	extensionOptions ExtensionOptions
	reverseSlots     chan struct{}
	remoteMu         sync.Mutex
	remoteForwards   map[string]*reverseListener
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
	ctx, cancel := context.WithCancel(ctx)
	if begin == nil {
		begin = func(sshprotocol.Operation) (sshprotocol.FinishOperation, error) {
			return func(int, error) {}, nil
		}
	}
	limit := extensionOptions.MaxOutboundStreams
	if limit <= 0 {
		limit = 64
	}
	if extensionOptions.ListenerStopTimeout <= 0 {
		extensionOptions.ListenerStopTimeout = DefaultListenerStopTimeout
	}
	return &Protocol{
		ctx: ctx, cancel: cancel, target: tgt, backend: operationBackend, begin: begin,
		metrics: recorder, defaultShell: defaultShell, envAllowed: envAllowed,
		extensionOptions: extensionOptions, reverseSlots: make(chan struct{}, limit),
		remoteForwards: make(map[string]*reverseListener),
	}
}

// onChannel authorizes one channel-open operation and rejects the channel when
// authorization denies it. A rejected channel reports ok false.
func (p *Protocol) onChannel(incoming cryptossh.NewChannel, operation sshprotocol.Operation) (sshprotocol.FinishOperation, bool) {
	finish, err := p.beginOperation(operation)
	if err != nil {
		_ = incoming.Reject(cryptossh.Prohibited, err.Error())
		return nil, false
	}
	return finish, true
}

// beginOperation authorizes one operation and returns the callback that records
// its result. A denied operation is recorded without running it.
func (p *Protocol) beginOperation(operation sshprotocol.Operation) (sshprotocol.FinishOperation, error) {
	finish, err := p.begin(operation)
	if err != nil {
		finish(0, nil)
		return nil, err
	}
	return finish, nil
}

// HandleChannel accepts supported Pod SSH channels and rejects all others.
func (p *Protocol) HandleChannel(conn cryptossh.Conn, channel cryptossh.NewChannel) {
	switch channel.ChannelType() {
	case sshprotocol.ChannelSession:
		p.handleSessionChannel(conn, channel)
	case sshprotocol.ChannelDirectTCPIP:
		p.handleDirectTCPIP(channel)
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
		return p.handleCancelTCPIPForward(request)
	case sshprotocol.RequestKeepalive, sshprotocol.RequestNoMoreSessions:
		return true, nil
	default:
		return false, nil
	}
}

// Close cancels the operations owned by this SSH connection.
func (p *Protocol) Close() { p.cancel() }
