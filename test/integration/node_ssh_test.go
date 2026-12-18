//go:build integration

package integration

import (
	"encoding/base64"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	cryptossh "golang.org/x/crypto/ssh"
)

func TestNodeSSHEndToEnd(t *testing.T) {
	image := os.Getenv("KUBE_SSH_INTEGRATION_NODE_IMAGE")
	if image == "" {
		t.Skip("KUBE_SSH_INTEGRATION_NODE_IMAGE is not set")
	}
	release := "kube-ssh-integration-node-ssh"
	var nodeName string
	f := NewFrameworkWithOptions(t, FrameworkOptions{
		GatewayArgs: []string{
			"--managed-transport=apiserver",
			"--node-ssh-enabled=true",
			"--authentication-password=node-ops=node-secret",
			"--authorization-allow-all=false",
			"--authorization-kubernetes-sar=true",
		},
		BeforeStart: func(f *Framework) {
			res := f.Kubectl("get", "nodes", "-o", "jsonpath={.items[0].metadata.name}")
			if res.Code != 0 {
				t.Fatalf("get nodes failed: %s", res.Dump())
			}
			nodeName = strings.TrimSpace(res.Stdout)
			if nodeName == "" {
				t.Fatal("failed to discover cluster node name")
			}
			f.ApplyManifest(fmt.Sprintf(`
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata:
  name: %s-node-ssh
rules:
  - apiGroups: [""]
    resources: ["nodes/ssh"]
    resourceNames: [%q]
    verbs: ["create"]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata:
  name: %s-node-ssh
roleRef:
  apiGroup: rbac.authorization.k8s.io
  kind: ClusterRole
  name: %s-node-ssh
subjects:
  - kind: User
    name: node-ops
`, release, nodeName, release, release))
			t.Cleanup(func() {
				f.Kubectl("delete", "clusterrolebinding", release+"-node-ssh", "--ignore-not-found")
				f.Kubectl("delete", "clusterrole", release+"-node-ssh", "--ignore-not-found")
			})

			repository, tag := splitImage(image)
			install := f.Helm(
				"upgrade", "--install", release, filepath.Join("..", "..", "deploy", "kube-ssh"),
				"--namespace", f.Namespace,
				"--set", "kubeSsh.managed.transport=apiserver",
				"--set", "kubeSsh.nodeSSH.enabled=true",
				"--set", "kubeSsh.node.host.enabled=true",
				"--set", "kubeSsh.image.registry=",
				"--set", "kubeSsh.image.repository="+repository,
				"--set", "kubeSsh.image.tag="+tag,
				"--set", "kubeSsh.node.auth.mode=kubernetes",
			)
			t.Cleanup(func() {
				f.Helm("uninstall", release, "-n", f.Namespace, "--wait", "--ignore-not-found")
			})
			if install.Code != 0 {
				t.Fatalf("helm install failed: %s", install.Dump())
			}
			rollout := f.Kubectl("-n", f.Namespace, "rollout", "status", "daemonset/"+release+"-node", "--timeout=120s")
			if rollout.Code != 0 {
				t.Fatalf("node daemonset did not become ready: %s", rollout.Dump())
			}

			secret := f.Kubectl("-n", f.Namespace, "get", "secret", release+"-node-tls", "-o", "jsonpath={.data.ca\\.crt}")
			if secret.Code != 0 {
				t.Fatalf("read node CA failed: %s", secret.Dump())
			}
			caPEM, err := base64.StdEncoding.DecodeString(strings.TrimSpace(secret.Stdout))
			if err != nil {
				t.Fatalf("decode node CA: %v", err)
			}
			caFile := filepath.Join(t.TempDir(), "node-ca.crt")
			if err := os.WriteFile(caFile, caPEM, 0o600); err != nil {
				t.Fatal(err)
			}
			tokenRes := f.Kubectl("-n", f.Namespace, "create", "token", release, "--audience", "kube-ssh-node", "--duration", "1h")
			if tokenRes.Code != 0 {
				t.Fatalf("create gateway token failed: %s", tokenRes.Dump())
			}
			tokenFile := filepath.Join(t.TempDir(), "node-token")
			if err := os.WriteFile(tokenFile, []byte(strings.TrimSpace(tokenRes.Stdout)), 0o600); err != nil {
				t.Fatal(err)
			}
			f.GatewayArgs = append(f.GatewayArgs,
				"--node-server-name="+release+"-node."+f.Namespace+".svc",
				"--node-ca-file="+caFile,
				"--node-auth-mode=kubernetes",
				"--node-auth-oidc-token-file="+tokenFile,
			)
		},
	})

	output, err := f.SSHClientExec("node+"+nodeName, cryptossh.Password("node-secret"), "hostname && env")
	if err != nil {
		t.Fatalf("node SSH exec failed: %v\n%s", err, output)
	}
	if !strings.Contains(output, nodeName) {
		t.Fatalf("node SSH output did not include node name %q:\n%s", nodeName, output)
	}
	if strings.Contains(output, "TLS_KEY_FILE=") || strings.Contains(output, "NODE_AUTH_MODE=") {
		t.Fatalf("node SSH leaked container env:\n%s", output)
	}
}
