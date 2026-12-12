package podssh

import (
	"fmt"
	"io"
	"strconv"

	cryptossh "golang.org/x/crypto/ssh"
	protocol "xiaoshiai.cn/kube-ssh/extension-protocol"
	"xiaoshiai.cn/kube-ssh/pkg/ioproxy"
	"xiaoshiai.cn/kube-ssh/pkg/metrics"
	"xiaoshiai.cn/kube-ssh/pkg/podssh/backend"
	"xiaoshiai.cn/kube-ssh/pkg/podssh/backend/helper"
	"xiaoshiai.cn/kube-ssh/pkg/sshprotocol"
)

type directTCPIPData struct {
	DestAddr   string
	DestPort   uint32
	OriginAddr string
	OriginPort uint32
}

func (s *Protocol) handleDirectTCPIP(newChan cryptossh.NewChannel) {
	data := directTCPIPData{}
	if err := cryptossh.Unmarshal(newChan.ExtraData(), &data); err != nil {
		_ = newChan.Reject(cryptossh.ConnectionFailed, "error parsing direct-tcpip data: "+err.Error())
		return
	}

	operation := sshprotocol.Operation{
		ChannelType:     sshprotocol.ChannelDirectTCPIP,
		DestinationHost: data.DestAddr,
		DestinationPort: data.DestPort,
		OriginHost:      data.OriginAddr,
		OriginPort:      data.OriginPort,
	}
	finish, ok := s.onChannel(newChan, operation)
	if !ok {
		return
	}
	remote, err := s.openDirectTCPIPRemote(data)
	if err != nil {
		finish(0, err)
		_ = newChan.Reject(cryptossh.ConnectionFailed, err.Error())
		return
	}
	defer remote.Close()
	ch, requests, err := newChan.Accept()
	if err != nil {
		finish(0, err)
		return
	}
	go cryptossh.DiscardRequests(requests)
	proxyErr := ioproxy.ProxyWithObserver(s.ctx, ch, remote, s.metrics, metrics.StreamKindDirectTCPIP,
		metrics.StreamDirectionClientToBackend, metrics.StreamDirectionBackendToClient)
	finish(0, proxyErr)
}

func (s *Protocol) openDirectTCPIPRemote(data directTCPIPData) (ioproxy.HalfCloser, error) {
	if data.DestPort == 0 || data.DestPort > 65535 {
		return nil, fmt.Errorf("invalid port %d", data.DestPort)
	}
	if backend.IsPodLoopbackHost(data.DestAddr) {
		return s.backend.PortForward(s.ctx, backend.PortForwardRequest{
			Target: s.target,
			Port:   data.DestPort,
		})
	}
	process := &dialProcess{startHelper(s.ctx, s.backend, backend.HelperExecRequest{
		StreamRequest: backend.StreamRequest{Target: s.target, Stderr: io.Discard},
		Capability:    helper.CommandDial,
		Command:       []string{helper.CommandDial, data.DestAddr, strconv.FormatUint(uint64(data.DestPort), 10)},
	})}
	payload, err := protocol.ReadReply(process)
	if err != nil {
		_ = process.Close()
		return nil, fmt.Errorf("helper dial: %w", err)
	}
	if len(payload) != 0 {
		_ = process.Close()
		return nil, fmt.Errorf("unexpected dial readiness payload")
	}
	return process, nil
}

// dialProcess maps the helper's terminal result to a forwarding error for the
// proxy observer after both directions have drained.
type dialProcess struct{ *helperProcess }

func (p *dialProcess) Wait() error {
	code, err := p.helperProcess.Wait()
	if err != nil {
		return err
	}
	if code != 0 {
		return fmt.Errorf("dial helper exited with status %d", code)
	}
	return nil
}
