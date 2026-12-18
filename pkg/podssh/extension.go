package podssh

import (
	"fmt"
	"strings"
	"sync"
	"time"

	cryptossh "golang.org/x/crypto/ssh"
	"xiaoshiai.cn/kube-ssh/pkg/backend/helper"
	"xiaoshiai.cn/kube-ssh/pkg/extension"
	"xiaoshiai.cn/kube-ssh/pkg/ioproxy"
	"xiaoshiai.cn/kube-ssh/pkg/metrics"
	"xiaoshiai.cn/kube-ssh/pkg/sshprotocol"
)

// DefaultListenerStopTimeout bounds the wait for a listener to acknowledge stop.
const DefaultListenerStopTimeout = 5 * time.Second

// ExtensionOptions configures container extension routing for one connection.
type ExtensionOptions struct {
	// Disabled rejects all extension channels, session requests, and subsystems
	// without invoking exec-extension.
	Disabled bool
	// ExtensionRoots lists container extension roots in search order.
	ExtensionRoots []string
	// EnvOverrides lists names an external extension may set in its session.
	EnvOverrides []string
	// MaxOutboundStreams limits simultaneous reverse streams on the SSH connection.
	MaxOutboundStreams int
	// ListenerStopTimeout bounds the wait for a stop acknowledgement.
	// Nonpositive values use the default.
	ListenerStopTimeout time.Duration
	// GracePeriod controls process group termination for external entries.
	GracePeriod time.Duration
}

func (p *Protocol) extensionCommand(kind, name string) []string {
	command := []string{helper.CommandExecExtension, "--kind", kind, "--name", name}
	for _, root := range p.extensionOptions.ExtensionRoots {
		command = append(command, "--extension-root", root)
	}
	if grace := p.extensionOptions.GracePeriod; grace > 0 {
		command = append(command, "--grace-period", grace.String())
	}
	return command
}

func (p *Protocol) handleExtensionChannel(conn cryptossh.Conn, incoming cryptossh.NewChannel) {
	if p.extensionOptions.Disabled {
		_ = incoming.Reject(cryptossh.UnknownChannelType, "extensions are disabled")
		return
	}
	name := incoming.ChannelType()
	finish, ok := p.onChannel(incoming, sshprotocol.Operation{ChannelType: name})
	if !ok {
		return
	}
	session, _, err := p.openExtension(externalEntry{kind: extension.KindChannels, name: name}, incoming.ExtraData())
	if err != nil {
		finish(0, err)
		_ = incoming.Reject(cryptossh.ConnectionFailed, err.Error())
		return
	}
	defer session.abort()
	ch, requests, err := incoming.Accept()
	if err != nil {
		finish(0, err)
		return
	}
	go cryptossh.DiscardRequests(requests)
	var reverse sync.WaitGroup
	if session.helper != nil {
		reverse.Go(func() { p.serveReverseStreams(p.ctx, conn, session.helper.mux) })
	}
	proxyErr := ioproxy.ProxyWithObserver(p.ctx, ch, session.stream, p.metrics, metrics.StreamKindSSHExtension,
		metrics.StreamDirectionClientToBackend, metrics.StreamDirectionBackendToClient)
	session.abort()
	reverse.Wait()
	finish(0, proxyErr)
}

// readExtensionEnvironment returns the reply payload and the validated
// environment an external request supplies.
func (p *Protocol) readExtensionEnvironment(payload []byte) ([]byte, map[string]string, error) {
	var reply struct{ Reply, Env []byte }
	if err := cryptossh.Unmarshal(payload, &reply); err != nil {
		return nil, nil, err
	}
	env := make(map[string]string)
	if len(reply.Env) > 0 {
		for item := range strings.SplitSeq(string(reply.Env), "\x00") {
			key, val, ok := strings.Cut(item, "=")
			if !ok {
				return nil, nil, fmt.Errorf("invalid extension environment entry")
			}
			env[key] = val
		}
	}
	if err := extension.ValidateEnvOverrides(env, p.extensionOptions.EnvOverrides, false); err != nil {
		return nil, nil, err
	}
	return reply.Reply, env, nil
}

func agentReverse(metadata []byte) (reverseChannel, error) {
	if len(metadata) != 0 {
		return reverseChannel{}, fmt.Errorf("unexpected agent channel data")
	}
	return reverseChannel{Type: sshprotocol.ChannelAgent}, nil
}

func extensionRequestRoute(request string) channelRoute {
	if request != "x11-req" {
		return externalReverse
	}
	return func(metadata []byte) (reverseChannel, error) {
		channel, err := externalReverse(metadata)
		if err != nil {
			return channel, err
		}
		if channel.Type != "x11" {
			return reverseChannel{}, fmt.Errorf("x11 request cannot open channel %q", channel.Type)
		}
		var origin tcpOrigin
		if err := cryptossh.Unmarshal(channel.Data, &origin); err != nil {
			return reverseChannel{}, err
		}
		return channel, nil
	}
}

func externalReverse(metadata []byte) (reverseChannel, error) {
	var channel reverseChannel
	if err := cryptossh.Unmarshal(metadata, &channel); err != nil {
		return channel, err
	}
	if channel.Type == "" || extension.IsReservedChannel(channel.Type) {
		return reverseChannel{}, fmt.Errorf("extension cannot open channel %q", channel.Type)
	}
	return channel, nil
}
