package podssh

import (
	"net"
	"strconv"

	cryptossh "golang.org/x/crypto/ssh"
	"xiaoshiai.cn/kube-ssh/pkg/podssh/backend/helper"
	"xiaoshiai.cn/kube-ssh/pkg/sshprotocol"
)

type remoteForwardRequest struct {
	BindAddr string
	BindPort uint32
}

func (r remoteForwardRequest) bind() string {
	return net.JoinHostPort(r.BindAddr, strconv.FormatUint(uint64(r.BindPort), 10))
}

func (p *Protocol) handleTCPIPForward(conn cryptossh.Conn, request *cryptossh.Request) (bool, []byte) {
	var bind remoteForwardRequest
	if err := cryptossh.Unmarshal(request.Payload, &bind); err != nil {
		return false, nil
	}
	operation := sshprotocol.Operation{
		RequestType: request.Type, BindHost: bind.BindAddr, BindPort: bind.BindPort,
	}
	finish, err := p.beginOperation(operation)
	if err != nil {
		return false, nil
	}
	listener, port, err := p.openForwardListener(request.Payload)
	if err != nil {
		finish(0, err)
		return false, nil
	}
	bound := remoteForwardRequest{BindAddr: bind.BindAddr, BindPort: port}
	key := bound.bind()
	p.addRemoteForward(key, listener)
	go func() {
		listener.serve(conn, bound.route)
		p.removeRemoteForward(key, listener)
	}()
	finish(0, nil)
	if bind.BindPort != 0 {
		return true, nil
	}
	return true, cryptossh.Marshal(struct{ Port uint32 }{port})
}

// openForwardListener starts the remote-forward helper and returns its listener
// with the port it bound.
func (p *Protocol) openForwardListener(payload []byte) (*reverseListener, uint32, error) {
	listener, reply, err := p.openListener([]string{helper.CommandForward}, payload)
	if err != nil {
		return nil, 0, err
	}
	var assigned struct{ Port uint32 }
	if err := cryptossh.Unmarshal(reply, &assigned); err != nil {
		listener.abort()
		return nil, 0, err
	}
	return listener, assigned.Port, nil
}

// addRemoteForward records a started forward under its bound address.
func (p *Protocol) addRemoteForward(key string, listener *reverseListener) {
	p.remoteMu.Lock()
	defer p.remoteMu.Unlock()
	p.remoteForwards[key] = listener
}

// removeRemoteForward deletes the entry only while it still names listener, so a
// late relay cannot drop a forward registered again under the same key.
func (p *Protocol) removeRemoteForward(key string, listener *reverseListener) {
	p.remoteMu.Lock()
	defer p.remoteMu.Unlock()
	if p.remoteForwards[key] == listener {
		delete(p.remoteForwards, key)
	}
}

// takeRemoteForward removes and returns the forward registered under key.
func (p *Protocol) takeRemoteForward(key string) *reverseListener {
	p.remoteMu.Lock()
	defer p.remoteMu.Unlock()
	listener := p.remoteForwards[key]
	delete(p.remoteForwards, key)
	return listener
}

type tcpOrigin struct {
	Host string
	Port uint32
}

func (r remoteForwardRequest) route(metadata []byte) (reverseChannel, error) {
	var origin tcpOrigin
	if err := cryptossh.Unmarshal(metadata, &origin); err != nil {
		return reverseChannel{}, err
	}
	return reverseChannel{Type: sshprotocol.ChannelForwardedTCPIP, Data: cryptossh.Marshal(struct {
		Host       string
		Port       uint32
		OriginHost string
		OriginPort uint32
	}{r.BindAddr, r.BindPort, origin.Host, origin.Port})}, nil
}

func (p *Protocol) handleCancelTCPIPForward(request *cryptossh.Request) (bool, []byte) {
	var bind remoteForwardRequest
	if err := cryptossh.Unmarshal(request.Payload, &bind); err != nil {
		return false, nil
	}
	listener := p.takeRemoteForward(bind.bind())
	if listener == nil {
		return true, nil
	}
	return listener.stop() == nil, nil
}
