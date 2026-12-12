//go:build e2e

package e2e

import (
	"bytes"
	"context"
	"fmt"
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

func TestHelmDeployment(t *testing.T) {
	fixture := startHelmFixture(t)
	output := runCommand(t, 30*time.Second, "ssh", []string{
		"-i", fixture.keyPath,
		"-F", "/dev/null",
		"-o", "BatchMode=yes",
		"-o", "StrictHostKeyChecking=no",
		"-o", "UserKnownHostsFile=/dev/null",
		"-o", "GlobalKnownHostsFile=/dev/null",
		"-o", "IdentityAgent=none",
		"-o", "IdentitiesOnly=yes",
		"-p", strconv.Itoa(fixture.port),
		fixture.user + "@127.0.0.1",
		"echo helm-ok",
	}, nil, nil)
	if string(output) != "helm-ok\n" {
		t.Fatalf("SSH output = %q, want helm-ok", output)
	}
}

func TestHelmExecStdin(t *testing.T) {
	fixture := startHelmFixture(t)
	output := runCommand(t, 30*time.Second, "ssh", []string{
		"-i", fixture.keyPath,
		"-F", "/dev/null",
		"-o", "BatchMode=yes",
		"-o", "StrictHostKeyChecking=no",
		"-o", "UserKnownHostsFile=/dev/null",
		"-o", "GlobalKnownHostsFile=/dev/null",
		"-o", "IdentityAgent=none",
		"-o", "IdentitiesOnly=yes",
		"-p", strconv.Itoa(fixture.port),
		fixture.user + "@127.0.0.1",
		"cat",
	}, strings.NewReader("stdin-through-exec\n"), nil)
	if string(output) != "stdin-through-exec\n" {
		t.Fatalf("SSH stdin output = %q", output)
	}
}

func TestHelmExecStdinGoClient(t *testing.T) {
	fixture := startHelmFixture(t)
	client, err := cryptossh.Dial("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(fixture.port)), &cryptossh.ClientConfig{
		User:            fixture.user,
		Auth:            []cryptossh.AuthMethod{cryptossh.PublicKeys(fixture.signer)},
		HostKeyCallback: cryptossh.InsecureIgnoreHostKey(),
		Timeout:         5 * time.Second,
	})
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer client.Close()
	for _, test := range []struct {
		name    string
		command string
		want    string
	}{
		{name: "cat", command: "cat", want: "stdin-through-exec\n"},
		{name: "redirect", command: "cat >/dev/null"},
	} {
		t.Run(test.name, func(t *testing.T) {
			session, err := client.NewSession()
			if err != nil {
				t.Fatalf("new session: %v", err)
			}
			defer session.Close()
			stdin, err := session.StdinPipe()
			if err != nil {
				t.Fatalf("stdin pipe: %v", err)
			}
			var stdout, stderr bytes.Buffer
			session.Stdout = &stdout
			session.Stderr = &stderr
			if err := session.Start(test.command); err != nil {
				t.Fatalf("start: %v", err)
			}
			if _, err := io.WriteString(stdin, "stdin-through-exec\n"); err != nil {
				t.Fatalf("write stdin: %v; stderr=%q", err, stderr.String())
			}
			if err := stdin.Close(); err != nil {
				t.Fatalf("close stdin: %v", err)
			}
			if err := session.Wait(); err != nil {
				t.Fatalf("wait: %v; stderr=%q", err, stderr.String())
			}
			if stdout.String() != test.want {
				t.Fatalf("stdout = %q, want %q; stderr=%q", stdout.String(), test.want, stderr.String())
			}
		})
	}
}

type helmFixture struct {
	port    int
	user    string
	keyPath string
	signer  cryptossh.Signer
}

func startHelmFixture(tb testing.TB) *helmFixture {
	tb.Helper()
	image := os.Getenv("KUBE_SSH_E2E_IMAGE")
	if image == "" {
		tb.Skip("KUBE_SSH_E2E_IMAGE is not set")
	}
	kubeconfig := os.Getenv("KUBECONFIG")
	if kubeconfig == "" {
		tb.Fatal("KUBECONFIG is not set")
	}
	namespace := fmt.Sprintf("kube-ssh-e2e-%d", time.Now().UnixNano())
	release := "kube-ssh-e2e"
	chart := filepath.Join("..", "..", "deploy", "kube-ssh")

	kubectl(tb, kubeconfig, "create", "namespace", namespace)
	tb.Cleanup(func() {
		helm(tb, kubeconfig, "uninstall", release, "-n", namespace, "--wait", "--ignore-not-found")
		kubectl(tb, kubeconfig, "delete", "namespace", namespace, "--ignore-not-found", "--wait=false")
	})

	keyPath := filepath.Join(tb.TempDir(), "id_ed25519")
	runCommand(tb, 10*time.Second, "ssh-keygen", []string{"-q", "-t", "ed25519", "-N", "", "-f", keyPath}, nil, nil)
	publicKey, err := os.ReadFile(keyPath + ".pub")
	if err != nil {
		tb.Fatal(err)
	}

	registry, repository, tag := splitImage(image)
	helm(tb, kubeconfig,
		"upgrade", "--install", release, chart,
		"--namespace", namespace,
		"--create-namespace",
		"--wait",
		"--timeout", "3m",
		"--set", "kubeSsh.image.registry="+registry,
		"--set", "kubeSsh.image.repository="+repository,
		"--set", "kubeSsh.image.tag="+tag,
		"--set", "kubeSsh.service.type=ClusterIP",
	)

	applyManifest(tb, kubeconfig, fmt.Sprintf(`
apiVersion: v1
kind: Pod
metadata:
  name: shell
  namespace: %[1]s
  labels:
    app: shell
spec:
  containers:
  - name: app
    image: alpine:3.20
    command: ["sh", "-c", "sleep infinity"]
---
apiVersion: ssh.xiaoshiai.cn/v1
kind: Access
metadata:
  name: shell
  namespace: %[1]s
spec:
  selector:
    app: shell
  credentials:
  - username: alice
    publicKeys:
    - %q
`, namespace, strings.TrimSpace(string(publicKey))))
	kubectl(tb, kubeconfig, "-n", namespace, "wait", "--for=condition=Ready", "pod/shell", "--timeout=2m")
	kubectl(tb, kubeconfig, "-n", namespace, "wait", "--for=condition=Ready", "access/shell", "--timeout=2m")

	service := strings.TrimSpace(kubectlOutput(tb, kubeconfig, "-n", namespace, "get", "service",
		"-l", "app.kubernetes.io/instance="+release, "-o", "jsonpath={.items[0].metadata.name}"))
	if service == "" {
		tb.Fatal("chart did not create an SSH Service")
	}
	localPort := freePort(tb)
	forwardCtx, cancelForward := context.WithCancel(context.Background())
	forward := exec.CommandContext(forwardCtx, "kubectl", "-n", namespace, "port-forward", "svc/"+service, strconv.Itoa(localPort)+":22")
	forward.Env = append(os.Environ(), "KUBECONFIG="+kubeconfig)
	var forwardOutput bytes.Buffer
	forward.Stdout = &forwardOutput
	forward.Stderr = &forwardOutput
	if err := forward.Start(); err != nil {
		tb.Fatalf("start port-forward: %v", err)
	}
	tb.Cleanup(func() {
		cancelForward()
		_ = forward.Wait()
		if tb.Failed() {
			tb.Logf("port-forward output:\n%s", forwardOutput.String())
		}
	})
	waitTCP(tb, localPort)

	privateKey, err := os.ReadFile(keyPath)
	if err != nil {
		tb.Fatal(err)
	}
	signer, err := cryptossh.ParsePrivateKey(privateKey)
	if err != nil {
		tb.Fatalf("parse client key: %v", err)
	}
	return &helmFixture{port: localPort, user: namespace + ".shell.app", keyPath: keyPath, signer: signer}
}

func splitImage(image string) (string, string, string) {
	registry := ""
	repository := image
	if idx := strings.IndexByte(image, '/'); idx > 0 && strings.Contains(image[:idx], ".") {
		registry, repository = image[:idx], image[idx+1:]
	}
	tag := "latest"
	if idx := strings.LastIndexByte(repository, ':'); idx > 0 {
		repository, tag = repository[:idx], repository[idx+1:]
	}
	return registry, repository, tag
}

func kubectl(tb testing.TB, kubeconfig string, args ...string) {
	tb.Helper()
	runCommand(tb, 30*time.Second, "kubectl", args, nil, map[string]string{"KUBECONFIG": kubeconfig})
}

func kubectlOutput(tb testing.TB, kubeconfig string, args ...string) string {
	tb.Helper()
	return string(runCommand(tb, 30*time.Second, "kubectl", args, nil, map[string]string{"KUBECONFIG": kubeconfig}))
}

func helm(tb testing.TB, kubeconfig string, args ...string) {
	tb.Helper()
	runCommand(tb, 3*time.Minute, "helm", args, nil, map[string]string{"KUBECONFIG": kubeconfig})
}

func applyManifest(tb testing.TB, kubeconfig, manifest string) {
	tb.Helper()
	runCommand(tb, 30*time.Second, "kubectl", []string{"apply", "-f", "-"}, strings.NewReader(manifest), map[string]string{"KUBECONFIG": kubeconfig})
}

func runCommand(tb testing.TB, timeout time.Duration, name string, args []string, stdin *strings.Reader, env map[string]string) []byte {
	tb.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, name, args...)
	if stdin != nil {
		cmd.Stdin = stdin
	}
	values := map[string]string{}
	for _, item := range os.Environ() {
		key, value, ok := strings.Cut(item, "=")
		if ok {
			values[key] = value
		}
	}
	for key, value := range env {
		values[key] = value
	}
	for key, value := range values {
		cmd.Env = append(cmd.Env, key+"="+value)
	}
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		tb.Fatalf("%s %s: %v\n%s", name, strings.Join(args, " "), err, stderr.String())
	}
	return stdout.Bytes()
}

func waitTCP(tb testing.TB, port int) {
	tb.Helper()
	address := net.JoinHostPort("127.0.0.1", strconv.Itoa(port))
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		conn, err := net.DialTimeout("tcp", address, 200*time.Millisecond)
		if err == nil {
			_ = conn.Close()
			return
		}
		time.Sleep(100 * time.Millisecond)
	}
	tb.Fatalf("timed out waiting for %s", address)
}

func freePort(tb testing.TB) int {
	tb.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		tb.Fatal(err)
	}
	port := listener.Addr().(*net.TCPAddr).Port
	if err := listener.Close(); err != nil {
		tb.Fatal(err)
	}
	return port
}
