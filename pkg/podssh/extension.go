package podssh

import (
	"context"
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"time"

	cryptossh "golang.org/x/crypto/ssh"
	protocol "xiaoshiai.cn/kube-ssh/extension-protocol"
	"xiaoshiai.cn/kube-ssh/pkg/extension"
	"xiaoshiai.cn/kube-ssh/pkg/ioproxy"
	"xiaoshiai.cn/kube-ssh/pkg/metrics"
	"xiaoshiai.cn/kube-ssh/pkg/podssh/backend"
	"xiaoshiai.cn/kube-ssh/pkg/sshprotocol"
	"xiaoshiai.cn/kube-ssh/pkg/target"
)

// ExtensionOptions configures container extension routing for one connection.
type ExtensionOptions struct {
	// ExtensionRoots lists container extension roots in search order. An empty
	// list leaves the helper defaults in effect.
	ExtensionRoots []string
	// EnvOverrides lists the environment names an extension may inject into a
	// later shell or exec in the same SSH session.
	EnvOverrides []string
	// MaxOutboundStreams bounds concurrently active extension-initiated
	// channels on one SSH connection.
	MaxOutboundStreams int
	// GracePeriod is the interval between SIGTERM and SIGKILL for an extension
	// process group.
	GracePeriod time.Duration
}

func (o ExtensionOptions) withDefaults() ExtensionOptions {
	o.EnvOverrides = append([]string(nil), o.EnvOverrides...)
	if o.MaxOutboundStreams <= 0 {
		o.MaxOutboundStreams = 64
	}
	if o.GracePeriod <= 0 {
		o.GracePeriod = 5 * time.Second
	}
	o.ExtensionRoots = append([]string(nil), o.ExtensionRoots...)
	return o
}

type extensionKey struct {
	kind string
	name string
}

type extensionEntry struct {
	client  *protocol.Client
	process backend.ExtensionProcess
}

type extensionStart struct {
	done  chan struct{}
	entry *extensionEntry
	err   error
}

// extensionSessionPolicy records the outbound channel types an authorized
// operation may open through its extension session.
type extensionPolicyKey struct {
	entry     extensionKey
	channelID uint32
}

type extensionSessionPolicy struct {
	allowed          map[string]bool
	allowNonReserved bool
}

// extensionManager owns the container extension processes of one SSH
// connection and routes extension-initiated channels back to the SSH client.
type extensionManager struct {
	ctx      context.Context
	target   *target.Target
	backend  backend.Backend
	recorder metrics.StreamRecorder
	options  ExtensionOptions

	mu              sync.Mutex
	entries         map[extensionKey]*extensionEntry
	starting        map[extensionKey]*extensionStart
	policies        map[extensionPolicyKey]extensionSessionPolicy
	sessionChannels map[string]map[extensionPolicyKey]struct{}
	closed          bool
	activeOutbound  int
}

func newExtensionManager(
	ctx context.Context,
	tgt *target.Target,
	operationBackend backend.Backend,
	recorder metrics.StreamRecorder,
	options ExtensionOptions,
) *extensionManager {
	return &extensionManager{
		ctx:             ctx,
		target:          tgt,
		backend:         operationBackend,
		recorder:        recorder,
		options:         options.withDefaults(),
		entries:         make(map[extensionKey]*extensionEntry),
		starting:        make(map[extensionKey]*extensionStart),
		policies:        make(map[extensionPolicyKey]extensionSessionPolicy),
		sessionChannels: make(map[string]map[extensionPolicyKey]struct{}),
	}
}

// RegisterChannelPolicy authorizes the channel types one extension operation may
// open. The caller registers the policy after the operation is authorized.
func (m *extensionManager) RegisterChannelPolicy(entry extensionKey, channelID uint32, sessionID string, allowed []string, allowNonReserved bool) {
	if channelID == 0 {
		return
	}
	policy := extensionSessionPolicy{
		allowed:          make(map[string]bool, len(allowed)),
		allowNonReserved: allowNonReserved,
	}
	for _, channelType := range allowed {
		policy.allowed[channelType] = true
	}
	key := extensionPolicyKey{entry: entry, channelID: channelID}
	m.mu.Lock()
	m.policies[key] = policy
	if sessionID != "" {
		if m.sessionChannels[sessionID] == nil {
			m.sessionChannels[sessionID] = make(map[extensionPolicyKey]struct{})
		}
		m.sessionChannels[sessionID][key] = struct{}{}
	}
	m.mu.Unlock()
}

// RemoveChannelPolicy stops new outbound channels for one extension operation.
func (m *extensionManager) RemoveChannelPolicy(entry extensionKey, channelID uint32) {
	key := extensionPolicyKey{entry: entry, channelID: channelID}
	m.mu.Lock()
	delete(m.policies, key)
	for sessionID, channels := range m.sessionChannels {
		delete(channels, key)
		if len(channels) == 0 {
			delete(m.sessionChannels, sessionID)
		}
	}
	m.mu.Unlock()
}

func (m *extensionManager) channelPolicy(entry extensionKey, channelID uint32) (extensionSessionPolicy, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	policy, ok := m.policies[extensionPolicyKey{entry: entry, channelID: channelID}]
	return policy, ok
}

// Acquire returns the extension process for kind and name, starting it on first
// use and reusing it for the connection lifetime.
func (m *extensionManager) Acquire(ctx context.Context, conn cryptossh.Conn, kind, name string) (*protocol.Client, error) {
	key := extensionKey{kind: kind, name: name}
	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		return nil, protocol.ErrClientClosed
	}
	if entry, ok := m.entries[key]; ok {
		m.mu.Unlock()
		return entry.client, nil
	}
	start, ok := m.starting[key]
	if ok {
		m.mu.Unlock()
		select {
		case <-start.done:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
		if start.err != nil {
			return nil, start.err
		}
		return start.entry.client, nil
	}
	start = &extensionStart{done: make(chan struct{})}
	m.starting[key] = start
	m.mu.Unlock()

	entry, err := m.startExtension(ctx, conn, key)

	m.mu.Lock()
	delete(m.starting, key)
	switch {
	case err != nil:
		start.err = err
	case m.closed:
		start.err = protocol.ErrClientClosed
		_ = entry.client.Close()
		_ = entry.process.Close()
	default:
		m.entries[key] = entry
		start.entry = entry
	}
	close(start.done)
	m.mu.Unlock()
	if start.err != nil {
		return nil, start.err
	}
	return entry.client, nil
}

func (m *extensionManager) startExtension(ctx context.Context, conn cryptossh.Conn, key extensionKey) (*extensionEntry, error) {
	process, err := m.backend.Extension(m.ctx, backend.ExtensionRequest{
		Target:         m.target,
		Kind:           key.kind,
		Name:           key.name,
		ExtensionRoots: m.options.ExtensionRoots,
		GracePeriod:    m.options.GracePeriod,
	})
	if err != nil {
		return nil, err
	}
	client, err := protocol.NewClient(ctx, protocol.NewStdioConn(process.Stdout(), process.Stdin()), m.openChannelHandler(conn, key))
	if err != nil {
		return nil, m.extensionStartError(process, err)
	}
	slog.InfoContext(m.ctx, "container extension started", "kind", key.kind, "name", key.name)
	return &extensionEntry{client: client, process: process}, nil
}

func (m *extensionManager) extensionStartError(process backend.ExtensionProcess, err error) error {
	_ = process.Close()
	waitDone := make(chan struct{})
	go func() {
		_ = process.Wait()
		close(waitDone)
	}()
	select {
	case <-waitDone:
	case <-time.After(2 * time.Second):
	}
	if stderr := strings.TrimSpace(process.Stderr()); stderr != "" {
		return fmt.Errorf("%w: %s", err, stderr)
	}
	return err
}

// NotifySessionClosed tells every extension process used by a session that the
// session ended. Active extension-initiated channels stay open.
func (m *extensionManager) NotifySessionClosed(sessionID string, keys []extensionKey) {
	m.mu.Lock()
	for key := range m.sessionChannels[sessionID] {
		delete(m.policies, key)
	}
	delete(m.sessionChannels, sessionID)
	m.mu.Unlock()
	if sessionID == "" || len(keys) == 0 {
		return
	}
	clients := make([]*protocol.Client, 0, len(keys))
	m.mu.Lock()
	for _, key := range keys {
		if entry, ok := m.entries[key]; ok {
			clients = append(clients, entry.client)
		}
	}
	m.mu.Unlock()
	for _, client := range clients {
		done := make(chan struct{})
		go func() {
			_ = client.NotifySessionClosed(sessionID)
			close(done)
		}()
		select {
		case <-done:
		case <-time.After(time.Second):
			slog.WarnContext(m.ctx, "notify extension session closed timed out", "session_id", sessionID)
		}
	}
}

// Close releases every extension process owned by the connection.
func (m *extensionManager) Close() {
	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		return
	}
	m.closed = true
	entries := make([]*extensionEntry, 0, len(m.entries))
	for _, entry := range m.entries {
		entries = append(entries, entry)
	}
	m.entries = nil
	m.policies = nil
	m.sessionChannels = nil
	m.mu.Unlock()
	for _, entry := range entries {
		_ = entry.client.Close()
		_ = entry.process.Close()
	}
}

// builtinClient returns the connection-scoped built-in extension host.
func (m *extensionManager) builtinClient(ctx context.Context, conn cryptossh.Conn) (*protocol.Client, error) {
	return m.Acquire(ctx, conn, extension.BuiltinKind, extension.BuiltinCore)
}

func (m *extensionManager) openChannelHandler(conn cryptossh.Conn, entry extensionKey) protocol.OpenChannelHandler {
	return func(ctx context.Context, channel *protocol.IncomingChannel) {
		m.handleOutboundChannel(ctx, conn, entry, channel)
	}
}

func (m *extensionManager) handleOutboundChannel(ctx context.Context, conn cryptossh.Conn, entry extensionKey, channel *protocol.IncomingChannel) {
	reject := func(code protocol.ErrorCode, reason string) {
		if err := channel.Reject(code, reason); err != nil {
			slog.WarnContext(m.ctx, "reject extension channel", "channel_type", channel.ChannelType, "err", err)
		}
	}
	if channel.ChannelType == "" {
		reject(protocol.ErrorInvalidArgument, "channel type is empty")
		return
	}
	policy, ok := m.channelPolicy(entry, channel.ParentChannelID)
	if !ok {
		reject(protocol.ErrorPermissionDenied, "no authorized extension operation")
		return
	}
	if extension.IsReservedChannel(channel.ChannelType) {
		if !policy.allowed[channel.ChannelType] {
			reject(protocol.ErrorPermissionDenied, "channel type is reserved for this extension operation")
			return
		}
	} else if !policy.allowNonReserved {
		reject(protocol.ErrorPermissionDenied, "channel type is not allowed for this extension operation")
		return
	}
	if !m.acquireOutbound() {
		reject(protocol.ErrorResourceExhausted, "outbound extension stream limit reached")
		return
	}
	defer m.releaseOutbound()

	sshChannel, requests, err := conn.OpenChannel(channel.ChannelType, channel.Data)
	if err != nil {
		reject(protocol.ErrorUnavailable, err.Error())
		return
	}
	go cryptossh.DiscardRequests(requests)
	if err := channel.Confirm(); err != nil {
		_ = sshChannel.Close()
		return
	}
	_ = ioproxy.ProxyWithObserver(
		ctx,
		sshChannel,
		channel,
		m.recorder,
		metrics.StreamKindSSHExtension,
		metrics.StreamDirectionClientToBackend,
		metrics.StreamDirectionBackendToClient,
	)
}

func (m *extensionManager) acquireOutbound() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed || m.activeOutbound >= m.options.MaxOutboundStreams {
		return false
	}
	m.activeOutbound++
	return true
}

func (m *extensionManager) releaseOutbound() {
	m.mu.Lock()
	m.activeOutbound--
	m.mu.Unlock()
}

// handleExtensionChannel routes one client-initiated, non-built-in channel to
// the matching container extension and proxies it after the extension accepts.
func (p *Protocol) handleExtensionChannel(conn cryptossh.Conn, newChan cryptossh.NewChannel) {
	channelType := newChan.ChannelType()
	operation := sshprotocol.Operation{ChannelType: channelType}
	finish, err := p.begin(operation)
	if err != nil {
		if finish != nil {
			finish(sshprotocol.OperationResult{})
		}
		_ = newChan.Reject(cryptossh.Prohibited, err.Error())
		return
	}
	client, err := p.extensions.Acquire(p.ctx, conn, extension.KindChannels, channelType)
	if err != nil {
		finish(sshprotocol.OperationResult{Err: err})
		_ = newChan.Reject(cryptossh.ConnectionFailed, err.Error())
		return
	}
	remoteChannel, err := client.OpenChannel(p.ctx, protocol.ChannelOpenRequest{
		ChannelType: channelType,
		Data:        newChan.ExtraData(),
	})
	if err != nil {
		finish(sshprotocol.OperationResult{Err: err})
		_ = newChan.Reject(cryptossh.ConnectionFailed, err.Error())
		return
	}
	channel, requests, err := newChan.Accept()
	if err != nil {
		_ = remoteChannel.Close()
		finish(sshprotocol.OperationResult{Err: err})
		return
	}
	go cryptossh.DiscardRequests(requests)
	proxyErr := ioproxy.ProxyWithObserver(
		p.ctx,
		channel,
		remoteChannel,
		p.metrics,
		metrics.StreamKindSSHExtension,
		metrics.StreamDirectionClientToBackend,
		metrics.StreamDirectionBackendToClient,
	)
	_ = remoteChannel.Close()
	finish(sshprotocol.OperationResult{Err: proxyErr})
}
