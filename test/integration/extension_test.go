//go:build integration

package integration

import (
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	cryptossh "golang.org/x/crypto/ssh"
)

func TestExtensionX11RequestAndChannel(t *testing.T) {
	extensionBinary := buildTestExtension(t)
	f := NewFrameworkWithOptions(t, FrameworkOptions{
		GatewayArgs: []string{
			"--authentication-anonymous",
			"--authorization-allow-all",
			"--policy-default-capability", "*",
			"--extension-root", "/tmp/kube-ssh-integration-extensions",
		},
	})
	f.EnsureDefaultFixture()
	installTestExtension(t, f, extensionBinary)

	address := net.JoinHostPort("127.0.0.1", strconv.Itoa(f.GatewayPort))
	client, err := cryptossh.Dial("tcp", address, &cryptossh.ClientConfig{
		User:            f.Namespace + ".shell.app",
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
	ok, err := session.SendRequest("x11-req", true, payload)
	if err != nil || !ok {
		t.Fatalf("x11-req accepted = %v, error = %v", ok, err)
	}

	command := "port=$(echo $DISPLAY | cut -d: -f2 | cut -d. -f1); port=$((6000+port)); { printf 'x11-integration'; sleep 2; } | nc 127.0.0.1 $port"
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

	buffer := make([]byte, len("x11-integration"))
	if _, err := io.ReadFull(channel, buffer); err != nil {
		t.Fatalf("channel ReadFull() error = %v", err)
	}
	if string(buffer) != "x11-integration" {
		t.Fatalf("channel read = %q", buffer)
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

func buildTestExtension(t *testing.T) []byte {
	t.Helper()
	path := filepath.Join(t.TempDir(), "kube-ssh-integration-extension")
	cmd := exec.Command("go", "build", "-trimpath", "-o", path, "./testextension")
	cmd.Env = append(os.Environ(), "CGO_ENABLED=0")
	if output, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("build test extension: %v\n%s", err, output)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read test extension: %v", err)
	}
	return data
}

func installTestExtension(t *testing.T, f *Framework, binary []byte) {
	t.Helper()
	const extensionDir = "/tmp/kube-ssh-integration-extensions/requests"
	script := "mkdir -p " + extensionDir + " && cat > " + extensionDir + "/x11-req && chmod 0755 " + extensionDir + "/x11-req"
	result := runCommand(60*time.Second, "kubectl", []string{
		"-n", f.Namespace, "exec", "-i", "shell", "--", "sh", "-c", script,
	}, strings.NewReader(string(binary)), map[string]string{"KUBECONFIG": f.Kubeconfig})
	if result.Code != 0 {
		t.Fatalf("install test extension:\n%s", result.Dump())
	}
}
