package podssh_test

import (
	"context"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/pkg/sftp"
	"golang.org/x/crypto/ssh/agent"
	"xiaoshiai.cn/kube-ssh/pkg/podssh/backend"
	"xiaoshiai.cn/kube-ssh/pkg/podssh/backend/helper"
	"xiaoshiai.cn/kube-ssh/pkg/sshprotocol"
)

func TestPodBuiltinSCP(t *testing.T) {
	backend := &builtinTestBackend{}
	address := startPodSSHServer(t, backend, allowBuiltinOperation)
	client := dialPodSSH(t, address)
	defer client.Close()

	session, err := client.NewSession()
	if err != nil {
		t.Fatal(err)
	}
	defer session.Close()
	stdin, err := session.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	stdout, err := session.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	if err := session.Start("scp -t " + dir); err != nil {
		t.Fatal(err)
	}
	if _, err := io.WriteString(stdin, "C0644 5 hello.txt\nhello\x00"); err != nil {
		t.Fatal(err)
	}
	ack := make([]byte, 3)
	if _, err := io.ReadFull(stdout, ack); err != nil {
		t.Fatal(err)
	}
	if string(ack) != "\x00\x00\x00" {
		t.Fatalf("scp ack = %q", ack)
	}
	if err := stdin.Close(); err != nil {
		t.Fatal(err)
	}
	if err := session.Wait(); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(filepath.Join(dir, "hello.txt"))
	if err != nil {
		t.Fatal(err)
	}
	if string(data) != "hello" {
		t.Fatalf("file data = %q", data)
	}
}

func TestPodBuiltinSFTP(t *testing.T) {
	backend := &builtinTestBackend{}
	address := startPodSSHServer(t, backend, allowBuiltinOperation)
	client := dialPodSSH(t, address)
	defer client.Close()

	session, err := client.NewSession()
	if err != nil {
		t.Fatal(err)
	}
	defer session.Close()
	stdin, err := session.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	stdout, err := session.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := session.RequestSubsystem("sftp"); err != nil {
		t.Fatal(err)
	}
	sftpClient, err := sftp.NewClientPipe(stdout, stdin)
	if err != nil {
		t.Fatal(err)
	}
	defer sftpClient.Close()
	path := filepath.Join(t.TempDir(), "hello.txt")
	file, err := sftpClient.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := io.WriteString(file, "hello"); err != nil {
		t.Fatal(err)
	}
	if err := file.Close(); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(data) != "hello" {
		t.Fatalf("file data = %q", data)
	}
}

func TestPodBuiltinDial(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.2:0")
	if err != nil {
		t.Skipf("127.0.0.2 is unavailable: %v", err)
	}
	defer listener.Close()
	go echoAcceptedConnection(listener)

	backend := &builtinTestBackend{}
	address := startPodSSHServer(t, backend, allowBuiltinOperation)
	client := dialPodSSH(t, address)
	defer client.Close()

	conn, err := client.Dial("tcp", listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	assertEcho(t, conn, "dial")
}

func TestPodBuiltinAgentForwarding(t *testing.T) {
	backend := &builtinTestBackend{}
	address := startPodSSHServer(t, backend, allowBuiltinOperation)
	client := dialPodSSH(t, address)
	defer client.Close()

	session, err := client.NewSession()
	if err != nil {
		t.Fatal(err)
	}
	defer session.Close()
	if err := agent.RequestAgentForwarding(session); err != nil {
		t.Fatal(err)
	}
	output, err := session.Output("echo $SSH_AUTH_SOCK")
	if err != nil {
		t.Fatal(err)
	}
	if string(output) != "agent-socket-ok\n" {
		t.Fatalf("agent socket check output = %q", output)
	}
}

func TestPodBuiltinRemoteForwarding(t *testing.T) {
	backend := &builtinTestBackend{}
	address := startPodSSHServer(t, backend, allowBuiltinOperation)
	client := dialPodSSH(t, address)
	defer client.Close()

	listener, err := client.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	go echoAcceptedConnection(listener)

	conn, err := net.DialTimeout("tcp", listener.Addr().String(), 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	assertEcho(t, conn, "remote")
}

func allowBuiltinOperation(sshprotocol.Operation) (sshprotocol.FinishOperation, error) {
	return func(sshprotocol.OperationResult) {}, nil
}

type builtinTestBackend struct {
	backend.Backend
}

func (b *builtinTestBackend) Exec(_ context.Context, req backend.ExecRequest) (int, error) {
	for _, arg := range req.Command {
		if path, ok := strings.CutPrefix(arg, "SSH_AUTH_SOCK="); ok {
			if _, err := os.Stat(path); err != nil {
				_, _ = fmt.Fprintln(req.Stdout, "agent-socket-missing")
				return 0, nil
			}
			_, _ = fmt.Fprintln(req.Stdout, "agent-socket-ok")
			return 0, nil
		}
	}
	_, _ = fmt.Fprintln(req.Stdout, strings.Join(req.Command, " "))
	return 0, nil
}

func (b *builtinTestBackend) Extension(ctx context.Context, _ backend.ExtensionRequest) (backend.ExtensionProcess, error) {
	gatewayConn, extensionConn := net.Pipe()
	go func() {
		_ = helper.ServeBuiltin(ctx, extensionConn, extensionConn)
	}()
	return &extensionTestProcess{conn: gatewayConn}, nil
}

func echoAcceptedConnection(listener net.Listener) {
	conn, err := listener.Accept()
	if err != nil {
		return
	}
	defer conn.Close()
	_, _ = io.Copy(conn, conn)
}

func assertEcho(t *testing.T, conn net.Conn, payload string) {
	t.Helper()
	if _, err := io.WriteString(conn, payload); err != nil {
		t.Fatal(err)
	}
	buffer := make([]byte, len(payload))
	if _, err := io.ReadFull(conn, buffer); err != nil {
		t.Fatal(err)
	}
	if string(buffer) != payload {
		t.Fatalf("echo = %q, want %q", buffer, payload)
	}
}

var _ backend.Backend = (*builtinTestBackend)(nil)
