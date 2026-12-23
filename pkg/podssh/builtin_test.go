package podssh_test

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/pkg/sftp"
	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"
	"xiaoshiai.cn/kube-ssh/pkg/backend"
)

func TestPodBuiltinHelpers(t *testing.T) {
	binary := filepath.Join(t.TempDir(), "kube-ssh-helper")
	build := exec.CommandContext(t.Context(), "go", "build", "-o", binary, "../../cmd/kube-ssh-helper")
	if output, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build kube-ssh-helper: %v\n%s", err, output)
	}
	backend := &builtinTestBackend{binary: binary}
	t.Run("SCP upload", func(t *testing.T) { testPodRawSCPUpload(t, backend) })
	t.Run("SCP missing file", func(t *testing.T) { testPodRawSCPMissingFile(t, backend) })
	t.Run("SFTP transfer", func(t *testing.T) { testPodRawSFTP(t, backend) })
	t.Run("dial", func(t *testing.T) { testPodRawDial(t, backend) })
	t.Run("dial refusal", func(t *testing.T) { testPodRawDialRefusal(t, backend) })
	t.Run("agent forwarding", func(t *testing.T) { testPodBuiltinAgentForwarding(t, backend) })
	t.Run("remote forwarding", func(t *testing.T) { testPodBuiltinRemoteForwarding(t, backend) })
	t.Run("X11 forwarding", func(t *testing.T) { testPodBuiltinX11Forwarding(t, backend) })
}

func testPodRawSCPUpload(t *testing.T, b backend.Backend) {
	address := startPodSSHServer(t, b, nil)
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

func testPodRawSCPMissingFile(t *testing.T, b backend.Backend) {
	address := startPodSSHServer(t, b, nil)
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
	var stdout, stderr bytes.Buffer
	session.Stdout = &stdout
	session.Stderr = &stderr
	if err := session.Start("scp -f " + filepath.Join(t.TempDir(), "missing")); err != nil {
		t.Fatal(err)
	}
	if _, err := io.WriteString(stdin, "\x00"); err != nil {
		t.Fatal(err)
	}
	// The SCP client keeps stdin open while waiting for the remote status.
	var exit *ssh.ExitError
	if err := session.Wait(); !errors.As(err, &exit) || exit.ExitStatus() != 1 {
		t.Fatalf("SCP exit = %v, want exit status 1", err)
	}
	if !strings.HasPrefix(stdout.String(), "\x01") || !strings.Contains(stdout.String(), "missing") {
		t.Fatalf("SCP stdout = %q, want protocol error for the missing file", &stdout)
	}
	if !strings.Contains(stderr.String(), "no such file or directory") {
		t.Fatalf("SCP stderr = %q, want file diagnostic on SSH extended data", &stderr)
	}
}

func testPodRawSFTP(t *testing.T, b backend.Backend) {
	address := startPodSSHServer(t, b, nil)
	client := dialPodSSH(t, address)
	defer client.Close()

	channel, requests, err := client.OpenChannel("session", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer channel.Close()
	if ok, err := channel.SendRequest("subsystem", true, ssh.Marshal(struct{ Name string }{"sftp"})); !ok || err != nil {
		t.Fatalf("request SFTP = %v, %v", ok, err)
	}
	sftpClient, err := sftp.NewClientPipe(channel, sshChannelInput{channel})
	if err != nil {
		t.Fatal(err)
	}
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
	if err := sftpClient.Close(); err != nil {
		t.Fatal(err)
	}
	request := <-requests
	if request == nil || request.Type != "exit-status" {
		t.Fatalf("SFTP terminal request = %v, want exit-status", request)
	}
	var status struct{ Code uint32 }
	if err := ssh.Unmarshal(request.Payload, &status); err != nil || status.Code != 0 {
		t.Fatalf("SFTP exit status = %d, decode error = %v", status.Code, err)
	}
}

type sshChannelInput struct{ ssh.Channel }

func (s sshChannelInput) Close() error { return s.CloseWrite() }

func testPodRawDial(t *testing.T, b backend.Backend) {
	listener, err := net.Listen("tcp", "127.0.0.2:0")
	if err != nil {
		t.Skipf("127.0.0.2 is unavailable: %v", err)
	}
	defer listener.Close()
	go echoAcceptedConnection(listener)

	address := startPodSSHServer(t, b, nil)
	client := dialPodSSH(t, address)
	defer client.Close()

	conn, err := client.Dial("tcp", listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	assertEcho(t, conn, "dial")
}

func testPodRawDialRefusal(t *testing.T, b backend.Backend) {
	listener, err := net.Listen("tcp", "127.0.0.2:0")
	if err != nil {
		t.Skipf("127.0.0.2 is unavailable: %v", err)
	}
	destination := listener.Addr().String()
	if err := listener.Close(); err != nil {
		t.Fatal(err)
	}

	address := startPodSSHServer(t, b, nil)
	client := dialPodSSH(t, address)
	defer client.Close()
	conn, err := client.Dial("tcp", destination)
	if conn != nil {
		_ = conn.Close()
	}
	var rejection *ssh.OpenChannelError
	if !errors.As(err, &rejection) || rejection.Reason != ssh.ConnectionFailed || !strings.Contains(rejection.Message, "connection refused") {
		t.Fatalf("Dial(%q) = %v, want SSH Connect Failed with connection refused", destination, err)
	}
}

func testPodBuiltinAgentForwarding(t *testing.T, b backend.Backend) {
	address := startPodSSHServer(t, b, nil)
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

func testPodBuiltinRemoteForwarding(t *testing.T, b backend.Backend) {
	address := startPodSSHServer(t, b, nil)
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
	if err := conn.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatal(err)
	}
	assertEcho(t, conn, "remote")
	if err := listener.Close(); err != nil {
		t.Fatal(err)
	}
	rebound, err := client.Listen("tcp", listener.Addr().String())
	if err != nil {
		t.Fatalf("listen on the canceled address: %v", err)
	}
	defer rebound.Close()
	assertEcho(t, conn, "still connected after cancel and rebind")
}

func testPodBuiltinX11Forwarding(t *testing.T, b backend.Backend) {
	t.Setenv("XDG_RUNTIME_DIR", t.TempDir())
	address := startPodSSHServer(t, b, nil)
	client := dialPodSSH(t, address)
	defer client.Close()

	x11Channels := client.HandleChannelOpen("x11")
	session, err := client.NewSession()
	if err != nil {
		t.Fatal(err)
	}
	defer session.Close()

	payload := ssh.Marshal(struct {
		SingleConnection bool
		AuthProtocol     string
		AuthCookie       string
		Screen           uint32
	}{false, "MIT-MAGIC-COOKIE-1", "00112233445566778899aabbccddeeff", 0})
	ok, err := session.SendRequest("x11-req", true, payload)
	if err != nil || !ok {
		t.Fatalf("x11-req accepted = %v, error = %v", ok, err)
	}

	output, err := session.Output("env")
	if err != nil {
		t.Fatal(err)
	}
	var display, xauth string
	for field := range strings.FieldsSeq(string(output)) {
		if v, ok := strings.CutPrefix(field, "DISPLAY="); ok {
			display = v
		}
		if v, ok := strings.CutPrefix(field, "XAUTHORITY="); ok {
			xauth = v
		}
	}
	if !strings.HasPrefix(display, "127.0.0.1:") || xauth == "" {
		t.Fatalf("env output = %q; want DISPLAY and XAUTHORITY", output)
	}

	// Open a fresh session to verify active reverse x11 forwarding before session closes.
	session2, err := client.NewSession()
	if err != nil {
		t.Fatal(err)
	}
	ok, err = session2.SendRequest("x11-req", true, payload)
	if err != nil || !ok {
		t.Fatalf("second x11-req accepted = %v, error = %v", ok, err)
	}
	stdout, err := session2.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := session2.Start("env"); err != nil {
		t.Fatal(err)
	}
	envOut, err := io.ReadAll(stdout)
	if err != nil {
		t.Fatal(err)
	}
	_ = session2.Wait()
	_ = session2.Close()
	if !strings.Contains(string(envOut), "DISPLAY=127.0.0.1:") {
		t.Fatalf("second env output = %q", envOut)
	}

	// Keep session3 running while x11-probe dials DISPLAY and exchanges bytes over the x11 channel.
	session3, err := client.NewSession()
	if err != nil {
		t.Fatal(err)
	}
	defer session3.Close()
	ok, err = session3.SendRequest("x11-req", true, payload)
	if err != nil || !ok {
		t.Fatalf("third x11-req accepted = %v, error = %v", ok, err)
	}
	if err := session3.Start("x11-probe"); err != nil {
		t.Fatal(err)
	}
	select {
	case newChan := <-x11Channels:
		ch, reqs, err := newChan.Accept()
		if err != nil {
			t.Fatal(err)
		}
		go ssh.DiscardRequests(reqs)
		buf := make([]byte, len("x11-ok"))
		if _, err := io.ReadFull(ch, buf); err != nil {
			t.Fatal(err)
		}
		if string(buf) != "x11-ok" {
			t.Fatalf("x11 channel read = %q, want x11-ok", buf)
		}
		if _, err := io.WriteString(ch, "ack"); err != nil {
			t.Fatal(err)
		}
		_ = ch.Close()
	case <-time.After(5 * time.Second):
		t.Fatal("no x11 channel opened")
	}
	if err := session3.Wait(); err != nil {
		t.Fatalf("session3 Wait() error = %v", err)
	}
}

type builtinTestBackend struct {
	backend.Backend
	binary string
}

func (b *builtinTestBackend) ExecHelper(ctx context.Context, req backend.HelperExecRequest) (int, error) {
	stdin, input, err := os.Pipe()
	if err != nil {
		return 1, err
	}
	defer input.Close()
	defer stdin.Close()
	command := exec.CommandContext(ctx, b.binary, req.Command...)
	command.Cancel = func() error { return command.Process.Signal(syscall.SIGTERM) }
	command.WaitDelay = 5 * time.Second
	command.Stdin = stdin
	command.Stdout = req.Stdout
	command.Stderr = req.Stderr
	if err := command.Start(); err != nil {
		return 1, err
	}
	_ = stdin.Close()
	// The OS pipe lets Wait report the process exit while the SSH client
	// still has its write side open, matching remote Kubernetes exec.
	go func() {
		_, _ = io.Copy(input, req.Stdin)
		_ = input.Close()
	}()
	if err := command.Wait(); err != nil {
		if status, ok := errors.AsType[*exec.ExitError](err); ok {
			return status.ExitCode(), nil
		}
		return 1, err
	}
	return 0, nil
}

func (b *builtinTestBackend) Exec(_ context.Context, req backend.ExecRequest) (int, error) {
	var display, xauth string
	isX11Probe := false
	for _, arg := range req.Command {
		if path, ok := strings.CutPrefix(arg, "SSH_AUTH_SOCK="); ok {
			if _, err := os.Stat(path); err != nil {
				_, _ = fmt.Fprintln(req.Stdout, "agent-socket-missing")
				return 0, nil
			}
			_, _ = fmt.Fprintln(req.Stdout, "agent-socket-ok")
			return 0, nil
		}
		if v, ok := strings.CutPrefix(arg, "DISPLAY="); ok {
			display = v
		}
		if v, ok := strings.CutPrefix(arg, "XAUTHORITY="); ok {
			xauth = v
		}
		if arg == "x11-probe" {
			isX11Probe = true
		}
	}
	if isX11Probe && display != "" && xauth != "" {
		if _, err := os.Stat(xauth); err != nil {
			return 1, err
		}
		_, rest, _ := strings.Cut(display, ":")
		numText, _, _ := strings.Cut(rest, ".")
		var num int
		_, _ = fmt.Sscanf(numText, "%d", &num)
		conn, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", 6000+num), 2*time.Second)
		if err != nil {
			return 1, err
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
		if _, err := io.WriteString(conn, "x11-ok"); err != nil {
			return 1, err
		}
		ack := make([]byte, len("ack"))
		if _, err := io.ReadFull(conn, ack); err != nil {
			return 1, err
		}
		if string(ack) != "ack" {
			return 1, fmt.Errorf("unexpected x11 ack %q", ack)
		}
		return 0, nil
	}
	_, _ = fmt.Fprintln(req.Stdout, strings.Join(req.Command, " "))
	return 0, nil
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
