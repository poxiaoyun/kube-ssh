package podssh

import (
	"errors"
	"log/slog"
	"net"
	"strconv"

	cryptossh "golang.org/x/crypto/ssh"
	protocol "xiaoshiai.cn/kube-ssh/extension-protocol"
	"xiaoshiai.cn/kube-ssh/pkg/extension"
	"xiaoshiai.cn/kube-ssh/pkg/sshprotocol"
)

type remoteForwardRequest struct {
	BindAddr string
	BindPort uint32
}

type remoteForwardState struct {
	channelID uint32
	finish    sshprotocol.FinishOperation
}

func (p *Protocol) handleTCPIPForward(conn cryptossh.Conn, request *cryptossh.Request) (bool, []byte) {
	data := remoteForwardRequest{}
	if err := cryptossh.Unmarshal(request.Payload, &data); err != nil {
		slog.WarnContext(p.ctx, "parse tcpip-forward request failed", "err", err)
		return false, nil
	}
	bind := net.JoinHostPort(data.BindAddr, strconv.FormatUint(uint64(data.BindPort), 10))

	operation := sshprotocol.Operation{
		RequestType: sshprotocol.RequestTCPIPForward,
		BindHost:    data.BindAddr,
		BindPort:    data.BindPort,
	}
	finish, err := p.begin(operation)
	if err != nil {
		if finish != nil {
			finish(sshprotocol.OperationResult{})
		}
		slog.WarnContext(p.ctx, "tcpip-forward denied", "reason", err)
		return false, nil
	}
	client, err := p.extensions.builtinClient(p.ctx, conn)
	if err != nil {
		finish(sshprotocol.OperationResult{Err: err})
		return false, nil
	}
	channelID := client.AllocateChannelID()
	entry := extensionKey{kind: extension.BuiltinKind, name: extension.BuiltinCore}
	p.extensions.RegisterChannelPolicy(entry, channelID, "", []string{extension.BuiltinForwardedTCPIPChannel}, false)
	reply, err := client.Request(p.ctx, protocol.RequestInput{
		ChannelID:   channelID,
		RequestType: extension.BuiltinTCPIPForward,
		Payload:     request.Payload,
	})
	if err != nil || !reply.Accepted {
		p.extensions.RemoveChannelPolicy(entry, channelID)
		if err == nil {
			err = errors.New("remote forwarding rejected")
		}
		finish(sshprotocol.OperationResult{Err: err})
		return false, nil
	}

	var forwarded struct{ Port uint32 }
	actualBind := bind
	if err := cryptossh.Unmarshal(reply.ReplyPayload, &forwarded); err == nil {
		actualBind = net.JoinHostPort(data.BindAddr, strconv.FormatUint(uint64(forwarded.Port), 10))
	}
	state := remoteForwardState{channelID: channelID, finish: finish}
	p.remoteMu.Lock()
	p.remoteForwards[bind] = state
	p.remoteForwards[actualBind] = state
	p.remoteMu.Unlock()
	return true, reply.ReplyPayload
}

func (p *Protocol) handleCancelTCPIPForward(conn cryptossh.Conn, request *cryptossh.Request) (bool, []byte) {
	data := remoteForwardRequest{}
	if err := cryptossh.Unmarshal(request.Payload, &data); err != nil {
		slog.WarnContext(p.ctx, "parse cancel-tcpip-forward request failed", "err", err)
		return false, nil
	}
	bind := net.JoinHostPort(data.BindAddr, strconv.FormatUint(uint64(data.BindPort), 10))
	p.remoteMu.Lock()
	state, ok := p.remoteForwards[bind]
	if !ok {
		p.remoteMu.Unlock()
		return true, nil
	}
	for key, candidate := range p.remoteForwards {
		if candidate.channelID == state.channelID {
			delete(p.remoteForwards, key)
		}
	}
	p.remoteMu.Unlock()

	client, err := p.extensions.builtinClient(p.ctx, conn)
	if err == nil {
		_, err = client.Request(p.ctx, protocol.RequestInput{
			ChannelID:   state.channelID,
			RequestType: extension.BuiltinCancelTCPIPForward,
			Payload:     request.Payload,
		})
	}
	if err != nil {
		slog.WarnContext(p.ctx, "cancel remote forward", "bind", bind, "err", err)
	}
	p.extensions.RemoveChannelPolicy(extensionKey{kind: extension.BuiltinKind, name: extension.BuiltinCore}, state.channelID)
	state.finish(sshprotocol.OperationResult{})
	return true, nil
}

func (p *Protocol) closeRemoteForwards() {
	p.remoteMu.Lock()
	states := make([]remoteForwardState, 0, len(p.remoteForwards))
	seen := make(map[uint32]bool, len(p.remoteForwards))
	for _, state := range p.remoteForwards {
		if seen[state.channelID] {
			continue
		}
		seen[state.channelID] = true
		states = append(states, state)
	}
	p.remoteForwards = nil
	p.remoteMu.Unlock()
	for _, state := range states {
		p.extensions.RemoveChannelPolicy(extensionKey{kind: extension.BuiltinKind, name: extension.BuiltinCore}, state.channelID)
		state.finish(sshprotocol.OperationResult{})
	}
}
