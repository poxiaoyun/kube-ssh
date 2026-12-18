package nodeclient_test

import (
	"os"
	"path/filepath"
	"testing"

	"xiaoshiai.cn/kube-ssh/pkg/node/client"
)

func TestClientEndpointAndValidation(t *testing.T) {
	tokenFile := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(tokenFile, []byte("jwt-token"), 0o600); err != nil {
		t.Fatal(err)
	}
	client, err := nodeclient.New(nodeclient.Options{
		Port:       10443,
		ServerName: "kube-ssh-node.kube-ssh.svc",
		CAFile:     "/tmp/ca.crt",
		Auth: nodeclient.AuthOptions{
			Mode: nodeclient.AuthModeOIDC,
			OIDC: nodeclient.OIDCAuthOptions{TokenFile: tokenFile},
		},
	})
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}
	u := client.Endpoint("10.0.0.10", "node", "worker-1", "exec")
	if got, want := u.String(), "https://10.0.0.10:10443/v1/node/worker-1/exec"; got != want {
		t.Fatalf("Endpoint() = %q, want %q", got, want)
	}
	cfg := client.RESTConfig(u)
	if cfg.Host != "https://10.0.0.10:10443" || cfg.ServerName != "kube-ssh-node.kube-ssh.svc" || cfg.BearerTokenFile != tokenFile {
		t.Fatalf("RESTConfig() = %+v", cfg)
	}

	if _, err := nodeclient.New(nodeclient.Options{Port: 70000, ServerName: "node"}); err == nil {
		t.Fatal("New() accepted invalid port")
	}
	if _, err := nodeclient.New(nodeclient.Options{Port: 10443}); err == nil {
		t.Fatal("New() accepted empty server name")
	}
}
