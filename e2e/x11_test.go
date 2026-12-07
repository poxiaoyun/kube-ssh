//go:build e2e

package e2e

import (
	"io"
	"net"
	"strconv"
	"testing"
	"time"

	cryptossh "golang.org/x/crypto/ssh"
	"xiaoshiai.cn/kube-ssh/pkg/sshprotocol"
)

func TestX11Forwarding(t *testing.T) {
	f := NewFrameworkWithOptions(t, FrameworkOptions{
		GatewayArgs: []string{
			"--authentication-anonymous",
			"--authorization-allow-all",
			"--policy-default-capability", "*",
		},
	})
	user := f.Namespace + ".shell.app"

	address := net.JoinHostPort("127.0.0.1", strconv.Itoa(f.GatewayPort))
	client, err := cryptossh.Dial("tcp", address, &cryptossh.ClientConfig{
		User:            user,
		Auth:            []cryptossh.AuthMethod{cryptossh.Password("anonymous")},
		HostKeyCallback: cryptossh.InsecureIgnoreHostKey(),
		Timeout:         30 * time.Second,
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
	defer session.Close()

	payload := cryptossh.Marshal(struct {
		SingleConnection bool
		AuthProtocol     string
		AuthCookie       string
		Screen           uint32
	}{false, "MIT-MAGIC-COOKIE-1", "00112233445566778899aabbccddeeff", 0})
	ok, err := session.SendRequest(sshprotocol.RequestX11, true, payload)
	if err != nil || !ok {
		t.Fatalf("x11-req accepted = %v, error = %v", ok, err)
	}

	command := "port=$(echo $DISPLAY | cut -d: -f2 | cut -d. -f1); port=$((6000+port)); { printf 'x11-e2e'; sleep 2; } | nc 127.0.0.1 $port"
	if err := session.Start(command); err != nil {
		t.Fatalf("Start() error = %v", err)
	}

	var newChannel cryptossh.NewChannel
	select {
	case newChannel = <-x11Channels:
	case <-time.After(10 * time.Second):
		t.Fatal("x11 channel was not opened")
	}
	channel, requests, err := newChannel.Accept()
	if err != nil {
		t.Fatalf("Accept() error = %v", err)
	}
	defer channel.Close()
	go cryptossh.DiscardRequests(requests)

	buf := make([]byte, len("x11-e2e"))
	if _, err := io.ReadFull(channel, buf); err != nil {
		t.Fatalf("channel ReadFull() error = %v", err)
	}
	if string(buf) != "x11-e2e" {
		t.Fatalf("channel read = %q", buf)
	}
	if _, err := channel.Write([]byte("ok")); err != nil {
		t.Fatalf("channel Write() error = %v", err)
	}
	if err := channel.Close(); err != nil {
		t.Fatalf("channel Close() error = %v", err)
	}
	if err := session.Wait(); err != nil {
		t.Fatalf("session Wait() error = %v", err)
	}
}
