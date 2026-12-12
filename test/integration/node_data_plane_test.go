//go:build integration

package integration

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	cryptossh "golang.org/x/crypto/ssh"
)

func TestNodeDataPlaneAuthentication(t *testing.T) {
	image := os.Getenv("KUBE_SSH_INTEGRATION_NODE_IMAGE")
	if image == "" {
		t.Skip("KUBE_SSH_INTEGRATION_NODE_IMAGE is not set")
	}
	for _, mode := range []string{"kubernetes", "signed"} {
		t.Run(mode, func(t *testing.T) {
			testNodeDataPlaneChart(t, image, mode)
		})
	}
}

func testNodeDataPlaneChart(t *testing.T, image, mode string) {
	release := "kube-ssh-integration-" + mode
	f := NewFrameworkWithOptions(t, FrameworkOptions{
		GatewayArgs: []string{
			"--managed-transport=cri",
			"--authentication-anonymous",
			"--authorization-allow-all",
		},
		BeforeStart: func(f *Framework) {
			args := installChartNode(t, f, image, release, mode)
			f.GatewayArgs = append(f.GatewayArgs, args...)
		},
	})

	command := "echo node-" + mode
	output, err := f.SSHClientExec(f.Namespace+".shell", cryptossh.Password("anonymous"), command)
	if err != nil {
		t.Fatalf("chart node %s exec failed: %v\n%s", mode, err, output)
	}
	if output != "node-"+mode+"\n" {
		t.Fatalf("chart node %s output = %q", mode, output)
	}
}

func installChartNode(t *testing.T, f *Framework, image, release, mode string) []string {
	t.Helper()
	repository, tag := splitImage(image)
	helmArgs := []string{
		"upgrade", "--install", release, filepath.Join("..", "..", "deploy", "kube-ssh"),
		"--namespace", f.Namespace,
		"--set", "kubeSsh.managed.transport=cri",
		"--set", "kubeSsh.image.registry=",
		"--set", "kubeSsh.image.repository=" + repository,
		"--set", "kubeSsh.image.tag=" + tag,
		"--set", "kubeSsh.node.auth.mode=" + mode,
	}

	privatePEM := []byte(nil)
	if mode == "signed" {
		publicPEM, private := newNodeSigningKey(t)
		privatePEM = private
		secretName := release + "-auth"
		f.ApplyManifest(fmt.Sprintf(`
apiVersion: v1
kind: Secret
metadata:
  name: %s
  namespace: %s
type: Opaque
data:
  private.pem: %s
  public.pem: %s
`, secretName, f.Namespace,
			base64.StdEncoding.EncodeToString(private),
			base64.StdEncoding.EncodeToString(publicPEM)))
		helmArgs = append(helmArgs, "--set", "kubeSsh.node.auth.signed.existingSecret="+secretName)
	}

	install := f.Helm(helmArgs...)
	t.Cleanup(func() {
		f.Helm("uninstall", release, "-n", f.Namespace, "--wait", "--ignore-not-found")
	})
	if install.Code != 0 {
		t.Fatalf("helm install failed: %s", install.Dump())
	}

	rollout := f.Kubectl("-n", f.Namespace, "rollout", "status", "daemonset/"+release+"-node", "--timeout=120s")
	if rollout.Code != 0 {
		pods := f.Kubectl("-n", f.Namespace, "get", "pods", "-l", "app.kubernetes.io/component=node", "-o", "wide")
		describe := f.Kubectl("-n", f.Namespace, "describe", "pods", "-l", "app.kubernetes.io/component=node")
		t.Fatalf("chart node daemonset did not become ready: %s\n%s\n%s", rollout.Dump(), pods.Dump(), describe.Dump())
	}

	secret := f.Kubectl("-n", f.Namespace, "get", "secret", release+"-node-tls", "-o", "jsonpath={.data.ca\\.crt}")
	if secret.Code != 0 {
		t.Fatalf("read chart node CA: %s", secret.Dump())
	}
	caPEM, err := base64.StdEncoding.DecodeString(strings.TrimSpace(secret.Stdout))
	if err != nil {
		t.Fatalf("decode chart node CA: %v", err)
	}
	caFile := filepath.Join(t.TempDir(), "ca.crt")
	if err := os.WriteFile(caFile, caPEM, 0o600); err != nil {
		t.Fatal(err)
	}

	args := []string{
		"--node-server-name=" + release + "-node." + f.Namespace + ".svc",
		"--node-ca-file=" + caFile,
		"--node-auth-mode=" + mode,
	}
	if mode == "kubernetes" {
		tokenFile := filepath.Join(t.TempDir(), "token")
		token := f.Kubectl("-n", f.Namespace, "create", "token", release, "--audience", "kube-ssh-node", "--duration", "1h")
		if token.Code != 0 {
			t.Fatalf("create chart gateway token: %s", token.Dump())
		}
		if err := os.WriteFile(tokenFile, []byte(strings.TrimSpace(token.Stdout)), 0o600); err != nil {
			t.Fatal(err)
		}
		return append(args, "--node-auth-oidc-token-file="+tokenFile)
	}

	privateFile := filepath.Join(t.TempDir(), "private.pem")
	if err := os.WriteFile(privateFile, privatePEM, 0o600); err != nil {
		t.Fatal(err)
	}
	return append(args, "--node-auth-signed-private-key-file="+privateFile)
}

func splitImage(image string) (string, string) {
	separator := strings.LastIndex(image, ":")
	if separator <= strings.LastIndex(image, "/") {
		return image, "latest"
	}
	return image[:separator], image[separator+1:]
}

func newNodeSigningKey(t *testing.T) ([]byte, []byte) {
	t.Helper()
	publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	publicDER, err := x509.MarshalPKIXPublicKey(publicKey)
	if err != nil {
		t.Fatal(err)
	}
	privateDER, err := x509.MarshalPKCS8PrivateKey(privateKey)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: publicDER}),
		pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: privateDER})
}
