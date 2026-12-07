package podssh_test

import (
	"net"
	"testing"
	"time"

	cryptossh "golang.org/x/crypto/ssh"
	"xiaoshiai.cn/kube-ssh/pkg/sshprotocol"
)

func TestX11SessionCloseKeepsActiveStream(t *testing.T) {
	executor := &execBackend{}
	forward := newTestX11Forward(false)
	address := startPodSSHServer(t, &x11TestBackend{execBackend: executor, forward: forward}, func(sshprotocol.Operation) (sshprotocol.FinishOperation, error) {
		return func(sshprotocol.OperationResult) {}, nil
	})
	client, err := cryptossh.Dial("tcp", address, &cryptossh.ClientConfig{
		User:            "default.notebook",
		Auth:            []cryptossh.AuthMethod{cryptossh.Password("secret")},
		HostKeyCallback: cryptossh.InsecureIgnoreHostKey(),
		Timeout:         time.Second,
	})
	if err != nil {
		t.Fatalf("Dial() error = %v", err)
	}
	defer client.Close()
	x11Channels := client.HandleChannelOpen("x11")
	session, err := client.NewSession()
	if err != nil {
		t.Fatalf("NewSession() error = %v", err)
	}

	payload := cryptossh.Marshal(struct {
		SingleConnection bool
		AuthProtocol     string
		AuthCookie       string
		Screen           uint32
	}{false, "MIT-MAGIC-COOKIE-1", "00112233", 0})
	ok, err := session.SendRequest(sshprotocol.RequestX11, true, payload)
	if err != nil || !ok {
		t.Fatalf("x11-req accepted = %v, error = %v", ok, err)
	}
	pipeClient, pipeServer := net.Pipe()
	defer pipeClient.Close()
	forward.streams <- pipeStream{Conn: pipeServer}

	var newChannel cryptossh.NewChannel
	select {
	case newChannel = <-x11Channels:
	case <-time.After(time.Second):
		t.Fatal("x11 channel was not opened")
	}
	channel, requests, err := newChannel.Accept()
	if err != nil {
		t.Fatalf("Accept() error = %v", err)
	}
	defer channel.Close()
	go cryptossh.DiscardRequests(requests)

	if err := session.Close(); err != nil {
		t.Fatalf("session Close() error = %v", err)
	}
	if _, err := pipeClient.Write([]byte("after-session")); err != nil {
		t.Fatalf("pipe Write() error = %v", err)
	}
	if got := readX11Exactly(t, channel, len("after-session")); got != "after-session" {
		t.Fatalf("channel read = %q", got)
	}
	select {
	case <-x11Channels:
		t.Fatal("new x11 channel opened after session close")
	case <-time.After(100 * time.Millisecond):
	}
}
