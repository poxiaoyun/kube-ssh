package podssh

import (
	"context"
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"time"

	cryptossh "golang.org/x/crypto/ssh"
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
	// StartTimeout bounds extension process startup and the ext.hello handshake.
	StartTimeout time.Duration
	// GracePeriod is the interval between SIGTERM and SIGKILL for an extension
	// process group.
	GracePeriod time.Duration
}

func (o ExtensionOptions) withDefaults() ExtensionOptions {
	o.EnvOverrides = append([]string(nil), o.EnvOverrides...)
	if o.MaxOutboundStreams <= 0 {
		o.MaxOutboundStreams = 64
	}
	if o.StartTimeout <= 0 {
		o.StartTimeout = 30 * time.Second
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
	client  *extension.Client
	process backend.ExtensionProcess
}

type extensionStart struct {
	done  chan struct{}
	entry *extensionEntry
	err   error
}

// extensionManager owns the container extension processes of one SSH
// connection and routes extension-initiated channels back to the SSH client.
type extensionManager struct {
	ctx      context.Context
	target   *target.Target
	backend  backend.Backend
	begin    sshprotocol.BeginOperationFunc
	recorder metrics.StreamRecorder
	options  ExtensionOptions

	mu             sync.Mutex
	entries        map[extensionKey]*extensionEntry
	starting       map[extensionKey]*extensionStart
	closed         bool
	activeOutbound int
}

func newExtensionManager(
	ctx context.Context,
	tgt *target.Target,
	operationBackend backend.Backend,
	begin sshprotocol.BeginOperationFunc,
	recorder metrics.StreamRecorder,
	options ExtensionOptions,
) *extensionManager {
	return &extensionManager{
		ctx:      ctx,
		target:   tgt,
		backend:  operationBackend,
		begin:    begin,
		recorder: recorder,
		options:  options.withDefaults(),
		entries:  make(map[extensionKey]*extensionEntry),
		starting: make(map[extensionKey]*extensionStart),
	}
}

// Acquire returns the extension process for kind and name, starting it on first
// use and reusing it for the connection lifetime.
func (m *extensionManager) Acquire(ctx context.Context, conn cryptossh.Conn, kind, name string) (*extension.Client, error) {
	key := extensionKey{kind: kind, name: name}
	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		return nil, extension.ErrClientClosed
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
		start.err = extension.ErrClientClosed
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
	startCtx, cancel := context.WithTimeout(ctx, m.options.StartTimeout)
	defer cancel()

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
	client, err := extension.NewClient(startCtx, process.Stdin(), process.Stdout(), m.openChannelHandler(conn))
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
	if sessionID == "" || len(keys) == 0 {
		return
	}
	clients := make([]*extension.Client, 0, len(keys))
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
	m.mu.Unlock()
	for _, entry := range entries {
		_ = entry.client.Close()
		_ = entry.process.Close()
	}
}

func (m *extensionManager) openChannelHandler(conn cryptossh.Conn) extension.OpenChannelHandler {
	return func(header extension.OpenChannelHeader, stream *extension.Stream) {
		m.handleOutboundChannel(conn, header, stream)
	}
}

func (m *extensionManager) handleOutboundChannel(conn cryptossh.Conn, header extension.OpenChannelHeader, stream *extension.Stream) {
	reject := func(reason string) {
		_ = extension.WriteFrame(stream, extension.StreamAck{OK: false, Error: reason})
		_ = stream.Close()
	}
	if header.ChannelType == "" || extension.IsReservedChannel(header.ChannelType) {
		reject("channel type is reserved or empty")
		return
	}
	if !m.acquireOutbound() {
		reject("outbound extension stream limit reached")
		return
	}
	defer m.releaseOutbound()

	operation := sshprotocol.Operation{ChannelType: header.ChannelType, Direction: sshprotocol.DirectionOutbound}
	finish, err := m.begin(operation)
	if err != nil {
		if finish != nil {
			finish(sshprotocol.OperationResult{})
		}
		reject(err.Error())
		return
	}
	channel, requests, err := conn.OpenChannel(header.ChannelType, header.ExtraData)
	if err != nil {
		finish(sshprotocol.OperationResult{Err: err})
		reject(err.Error())
		return
	}
	go cryptossh.DiscardRequests(requests)
	if err := extension.WriteFrame(stream, extension.StreamAck{OK: true}); err != nil {
		_ = channel.Close()
		finish(sshprotocol.OperationResult{Err: err})
		return
	}
	proxyErr := ioproxy.ProxyWithObserver(
		m.ctx,
		channel,
		stream,
		m.recorder,
		metrics.StreamKindSSHExtension,
		metrics.StreamDirectionClientToBackend,
		metrics.StreamDirectionBackendToClient,
	)
	finish(sshprotocol.OperationResult{Err: proxyErr})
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
	stream, _, cleanup, err := client.OpenStream(p.ctx, extension.StreamOpenHeader{
		Kind:      extension.StreamKindChannel,
		Name:      channelType,
		ExtraData: newChan.ExtraData(),
	})
	if err != nil {
		finish(sshprotocol.OperationResult{Err: err})
		_ = newChan.Reject(cryptossh.ConnectionFailed, err.Error())
		return
	}
	channel, requests, err := newChan.Accept()
	if err != nil {
		cleanup()
		_ = stream.Close()
		finish(sshprotocol.OperationResult{Err: err})
		return
	}
	go cryptossh.DiscardRequests(requests)
	proxyErr := ioproxy.ProxyWithObserver(
		p.ctx,
		channel,
		stream,
		p.metrics,
		metrics.StreamKindSSHExtension,
		metrics.StreamDirectionClientToBackend,
		metrics.StreamDirectionBackendToClient,
	)
	cleanup()
	finish(sshprotocol.OperationResult{Err: proxyErr})
}
