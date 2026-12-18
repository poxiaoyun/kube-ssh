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

	"github.com/pkg/sftp"
	cryptossh "golang.org/x/crypto/ssh"
)

func TestHelmNodeSSH(t *testing.T) {
	image := os.Getenv("KUBE_SSH_E2E_IMAGE")
	if image == "" {
		t.Skip("KUBE_SSH_E2E_IMAGE is not set")
	}
	kubeconfig := os.Getenv("KUBECONFIG")
	if kubeconfig == "" {
		t.Fatal("KUBECONFIG is not set")
	}

	namespace := fmt.Sprintf("kube-ssh-node-e2e-%d", time.Now().UnixNano())
	release := "kube-ssh-node-e2e"
	nodeAccessName := fmt.Sprintf("e2e-node-ops-%d", time.Now().UnixNano())
	chart := filepath.Join("..", "..", "deploy", "kube-ssh")

	nodeName := strings.TrimSpace(kubectlOutput(t, kubeconfig, "get", "nodes", "-o", "jsonpath={.items[0].metadata.name}"))
	if nodeName == "" {
		t.Fatal("failed to discover cluster node name")
	}

	kubectl(t, kubeconfig, "create", "namespace", namespace)
	t.Cleanup(func() {
		kubectl(t, kubeconfig, "delete", "nodeaccess", nodeAccessName, "--ignore-not-found")
		helm(t, kubeconfig, "uninstall", release, "-n", namespace, "--wait", "--ignore-not-found")
		kubectl(t, kubeconfig, "delete", "namespace", namespace, "--ignore-not-found", "--wait=false")
	})

	keyPath := filepath.Join(t.TempDir(), "id_ed25519")
	runCommand(t, 10*time.Second, "ssh-keygen", []string{"-q", "-t", "ed25519", "-N", "", "-f", keyPath}, nil, nil)
	publicKey, err := os.ReadFile(keyPath + ".pub")
	if err != nil {
		t.Fatal(err)
	}
	privateKey, err := os.ReadFile(keyPath)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := cryptossh.ParsePrivateKey(privateKey)
	if err != nil {
		t.Fatalf("parse client key: %v", err)
	}

	registry, repository, tag := splitImage(image)
	helm(t, kubeconfig,
		"upgrade", "--install", release, chart,
		"--namespace", namespace,
		"--create-namespace",
		"--wait",
		"--timeout", "3m",
		"--set", "kubeSsh.image.registry="+registry,
		"--set", "kubeSsh.image.repository="+repository,
		"--set", "kubeSsh.image.tag="+tag,
		"--set", "kubeSsh.service.type=ClusterIP",
		"--set", "kubeSsh.managed.transport=apiserver",
		"--set", "kubeSsh.nodeSSH.enabled=true",
		"--set", "kubeSsh.node.host.enabled=true",
	)
	kubectl(t, kubeconfig, "-n", namespace, "rollout", "status", "daemonset/"+release+"-node", "--timeout=2m")

	applyManifest(t, kubeconfig, fmt.Sprintf(`
apiVersion: ssh.xiaoshiai.cn/v1
kind: NodeAccess
metadata:
  name: %[1]s
spec:
  nodeNames:
  - %[2]q
  session:
    idleTimeout: 5m
  credentials:
  - username: alice
    publicKeys:
    - %[3]q
    capabilities:
      allow: [exec, sftp, local_forward]
  - username: restricted
    passwords:
    - restricted-token
    capabilities:
      allow: [exec]
`, nodeAccessName, nodeName, strings.TrimSpace(string(publicKey))))

	kubectl(t, kubeconfig, "wait", "--for=condition=Ready", "nodeaccess/"+nodeAccessName, "--timeout=2m")
	matchedNodes := strings.TrimSpace(kubectlOutput(t, kubeconfig, "get", "nodeaccess", nodeAccessName, "-o", "jsonpath={.status.matchedNodes}"))
	if matchedNodes != "1" {
		t.Fatalf("NodeAccess status.matchedNodes = %q, want 1", matchedNodes)
	}

	service := strings.TrimSpace(kubectlOutput(t, kubeconfig, "-n", namespace, "get", "service",
		"-l", "app.kubernetes.io/instance="+release, "-o", "jsonpath={.items[0].metadata.name}"))
	if service == "" {
		t.Fatal("chart did not create an SSH Service")
	}
	localPort := freePort(t)
	forwardCtx, cancelForward := context.WithCancel(context.Background())
	forward := exec.CommandContext(forwardCtx, "kubectl", "-n", namespace, "port-forward", "svc/"+service, strconv.Itoa(localPort)+":22")
	forward.Env = append(os.Environ(), "KUBECONFIG="+kubeconfig)
	var forwardOutput bytes.Buffer
	forward.Stdout = &forwardOutput
	forward.Stderr = &forwardOutput
	if err := forward.Start(); err != nil {
		t.Fatalf("start port-forward: %v", err)
	}
	t.Cleanup(func() {
		cancelForward()
		_ = forward.Wait()
		if t.Failed() {
			t.Logf("port-forward output:\n%s", forwardOutput.String())
		}
	})
	waitTCP(t, localPort)

	nodeUser := fmt.Sprintf("node+%s~%s", nodeAccessName, nodeName)
	addr := net.JoinHostPort("127.0.0.1", strconv.Itoa(localPort))

	t.Run("openssh exec sees host and clean env", func(t *testing.T) {
		output := string(runCommand(t, 30*time.Second, "ssh", []string{
			"-i", keyPath,
			"-F", "/dev/null",
			"-o", "BatchMode=yes",
			"-o", "StrictHostKeyChecking=no",
			"-o", "UserKnownHostsFile=/dev/null",
			"-o", "GlobalKnownHostsFile=/dev/null",
			"-o", "IdentityAgent=none",
			"-o", "IdentitiesOnly=yes",
			"-p", strconv.Itoa(localPort),
			nodeUser + "@127.0.0.1",
			"hostname && env",
		}, nil, nil))
		if !strings.Contains(output, nodeName) {
			t.Fatalf("node SSH output did not include node name %q:\n%s", nodeName, output)
		}
		if strings.Contains(output, "TLS_KEY_FILE=") || strings.Contains(output, "NODE_AUTH_MODE=") {
			t.Fatalf("node SSH leaked container env:\n%s", output)
		}
	})

	t.Run("go client exec stdin non-zero exit sftp and disabled extensions", func(t *testing.T) {
		client, err := cryptossh.Dial("tcp", addr, &cryptossh.ClientConfig{
			User:            nodeUser,
			Auth:            []cryptossh.AuthMethod{cryptossh.PublicKeys(signer)},
			HostKeyCallback: cryptossh.InsecureIgnoreHostKey(),
			Timeout:         10 * time.Second,
		})
		if err != nil {
			t.Fatalf("dial node SSH: %v", err)
		}
		defer client.Close()

		// Non-zero exit code propagation.
		s1, err := client.NewSession()
		if err != nil {
			t.Fatal(err)
		}
		if err := s1.Run("exit 7"); err == nil {
			t.Fatal("expected exit 7 error")
		} else if exitErr, ok := err.(*cryptossh.ExitError); !ok || exitErr.ExitStatus() != 7 {
			t.Fatalf("exit error = %v, want status 7", err)
		}
		_ = s1.Close()

		// SFTP write + read + remove on host filesystem via staged host helper.
		sftpClient, err := sftp.NewClient(client)
		if err != nil {
			t.Fatalf("sftp.NewClient: %v", err)
		}
		defer sftpClient.Close()
		remotePath := fmt.Sprintf("/tmp/kube-ssh-e2e-node-%d.txt", time.Now().UnixNano())
		f, err := sftpClient.Create(remotePath)
		if err != nil {
			t.Fatalf("sftp create %s: %v", remotePath, err)
		}
		if _, err := io.WriteString(f, "node-sftp-ok"); err != nil {
			_ = f.Close()
			t.Fatalf("sftp write: %v", err)
		}
		if err := f.Close(); err != nil {
			t.Fatalf("sftp close: %v", err)
		}
		t.Cleanup(func() { _ = sftpClient.Remove(remotePath) })
		rf, err := sftpClient.Open(remotePath)
		if err != nil {
			t.Fatalf("sftp open: %v", err)
		}
		data, err := io.ReadAll(rf)
		_ = rf.Close()
		if err != nil || string(data) != "node-sftp-ok" {
			t.Fatalf("sftp read = (%q, %v), want node-sftp-ok", string(data), err)
		}

		// Extensions are disabled on node targets.
		if _, _, err := client.OpenChannel("custom-ext@example.test", nil); err == nil {
			t.Fatal("OpenChannel succeeded for disabled node extensions")
		}
	})

	t.Run("restricted credential enforces capability allowlist", func(t *testing.T) {
		client, err := cryptossh.Dial("tcp", addr, &cryptossh.ClientConfig{
			User:            nodeUser,
			Auth:            []cryptossh.AuthMethod{cryptossh.Password("restricted-token")},
			HostKeyCallback: cryptossh.InsecureIgnoreHostKey(),
			Timeout:         10 * time.Second,
		})
		if err != nil {
			t.Fatalf("dial as restricted: %v", err)
		}
		defer client.Close()

		s, err := client.NewSession()
		if err != nil {
			t.Fatal(err)
		}
		out, err := s.Output("echo allowed-exec")
		_ = s.Close()
		if err != nil || string(out) != "allowed-exec\n" {
			t.Fatalf("restricted exec = (%q, %v), want allowed-exec", string(out), err)
		}

		if _, err := sftp.NewClient(client); err == nil {
			t.Fatal("restricted credential was allowed to start SFTP")
		}
	})
}
