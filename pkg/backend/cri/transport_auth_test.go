package cri_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes/fake"
	"xiaoshiai.cn/kube-ssh/pkg/backend"
	"xiaoshiai.cn/kube-ssh/pkg/backend/cri"
	"xiaoshiai.cn/kube-ssh/pkg/node/client"
	"xiaoshiai.cn/kube-ssh/pkg/podtarget"
	"xiaoshiai.cn/kube-ssh/pkg/target"
)

func TestTransportSendsNodeAuthentication(t *testing.T) {
	certificate, key := nodeCertificate(t)
	otherCertificate, _ := nodeCertificate(t)
	identity, err := tls.X509KeyPair(certificate, key)
	if err != nil {
		t.Fatal(err)
	}
	publicKey, privateKeyFile := writeEd25519Key(t)
	dir := t.TempDir()
	for name, contents := range map[string][]byte{
		"tls.crt": certificate, "tls.key": key, "other.crt": otherCertificate, "token": []byte("test-token"),
	} {
		if err := os.WriteFile(filepath.Join(dir, name), contents, 0o600); err != nil {
			t.Fatal(err)
		}
	}

	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var requests atomic.Int32
	var mu sync.Mutex
	var authorization string
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.TLS.ServerName != "kube-ssh-node" {
			t.Errorf("TLS server name = %q", r.TLS.ServerName)
		}
		mu.Lock()
		authorization = r.Header.Get("Authorization")
		mu.Unlock()
		requests.Add(1)
		http.Error(w, "authenticated node request", http.StatusForbidden)
	}))
	server.Listener.Close()
	server.Listener = listener
	server.TLS = &tls.Config{Certificates: []tls.Certificate{identity}}
	server.StartTLS()
	t.Cleanup(server.Close)
	_, portText, err := net.SplitHostPort(listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	port, err := strconv.Atoi(portText)
	if err != nil {
		t.Fatal(err)
	}
	pod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Namespace: "default", Name: "app", UID: "uid-1"},
		Spec:       corev1.PodSpec{NodeName: "node-a"},
		Status:     corev1.PodStatus{Phase: corev1.PodRunning, HostIP: "127.0.0.1"},
	}
	target := podtarget.Bind(target.Access{Namespace: "default", Name: "access"}, pod, "app")

	authentications := []struct {
		name string
		auth nodeclient.AuthOptions
	}{
		{name: "oidc", auth: nodeclient.AuthOptions{
			Mode: nodeclient.AuthModeOIDC,
			OIDC: nodeclient.OIDCAuthOptions{Audience: nodeclient.DefaultOIDCAudience, TokenFile: filepath.Join(dir, "token")},
		}},
		{name: "signed", auth: nodeclient.AuthOptions{
			Mode:   nodeclient.AuthModeSigned,
			Signed: nodeclient.SignedAuthOptions{PrivateKeyFile: privateKeyFile},
		}},
	}
	for _, authentication := range authentications {
		for _, operation := range []string{"exec", "helper", "portforward"} {
			t.Run(authentication.name+"/"+operation, func(t *testing.T) {
				transport, err := cri.New(fake.NewSimpleClientset(pod), nodeclient.Options{
					Port: port, ServerName: "kube-ssh-node", CAFile: filepath.Join(dir, "tls.crt"), Auth: authentication.auth,
				})
				if err != nil {
					t.Fatal(err)
				}
				ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
				defer cancel()
				before := requests.Load()
				mu.Lock()
				authorization = ""
				mu.Unlock()
				switch operation {
				case "exec":
					_, err = transport.Exec(ctx, backend.ExecRequest{Target: target, Command: []string{"true"}})
				case "helper":
					_, err = transport.ExecHelper(ctx, backend.HelperExecRequest{StreamRequest: backend.StreamRequest{Target: target}, Capability: "conn"})
				case "portforward":
					_, err = transport.PortForward(ctx, backend.PortForwardRequest{Target: target, Port: 8080})
				}
				if err == nil || !strings.Contains(err.Error(), "authenticated node request") {
					t.Fatalf("request did not reach the node handler: %v", err)
				}
				if requests.Load()-before != 1 {
					t.Fatalf("node requests = %d, want 1", requests.Load()-before)
				}
				mu.Lock()
				header := authorization
				mu.Unlock()
				switch authentication.name {
				case "oidc":
					if header != "Bearer test-token" {
						t.Fatalf("Authorization = %q, want bearer token", header)
					}
				case "signed":
					credentials, err := nodeclient.ParseSignedAuthorization(header)
					if err != nil {
						t.Fatalf("parse signed header: %v", err)
					}
					if credentials.KeyID != nodeclient.SigningKeyID(publicKey) {
						t.Fatalf("key ID = %q, want %q", credentials.KeyID, nodeclient.SigningKeyID(publicKey))
					}
				}
			})
		}
	}

	oidcAuth := nodeclient.AuthOptions{
		Mode: nodeclient.AuthModeOIDC,
		OIDC: nodeclient.OIDCAuthOptions{Audience: nodeclient.DefaultOIDCAudience, TokenFile: filepath.Join(dir, "token")},
	}
	for _, scenario := range []string{"wrong server name", "untrusted CA", "missing CA"} {
		t.Run(scenario, func(t *testing.T) {
			options := nodeclient.Options{Port: port, ServerName: "kube-ssh-node", CAFile: filepath.Join(dir, "tls.crt"), Auth: oidcAuth}
			switch scenario {
			case "wrong server name":
				options.ServerName = "other-node"
			case "untrusted CA":
				options.CAFile = filepath.Join(dir, "other.crt")
			case "missing CA":
				options.CAFile = filepath.Join(dir, "missing.crt")
			}
			transport, err := cri.New(fake.NewSimpleClientset(pod), options)
			if err != nil {
				t.Fatal(err)
			}
			before := requests.Load()
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			if _, err := transport.Exec(ctx, backend.ExecRequest{Target: target, Command: []string{"true"}}); err == nil {
				t.Fatal("expected TLS failure")
			}
			if requests.Load() != before {
				t.Fatal("invalid TLS configuration reached the node handler")
			}
		})
	}
}

func TestNewValidatesNodeAuthentication(t *testing.T) {
	for _, test := range []struct {
		name    string
		options nodeclient.Options
	}{
		{name: "missing server name", options: nodeclient.Options{CAFile: "ca.crt"}},
		{name: "invalid mode", options: nodeclient.Options{ServerName: "node", CAFile: "ca.crt", Auth: nodeclient.AuthOptions{Mode: "mtls"}}},
		{name: "missing token", options: nodeclient.Options{ServerName: "node", CAFile: "ca.crt", Auth: nodeclient.AuthOptions{
			Mode: nodeclient.AuthModeOIDC, OIDC: nodeclient.OIDCAuthOptions{TokenFile: filepath.Join(t.TempDir(), "missing-token")},
		}}},
		{name: "missing signing key", options: nodeclient.Options{ServerName: "node", CAFile: "ca.crt", Auth: nodeclient.AuthOptions{
			Mode: nodeclient.AuthModeSigned, Signed: nodeclient.SignedAuthOptions{PrivateKeyFile: filepath.Join(t.TempDir(), "missing-key")},
		}}},
	} {
		t.Run(test.name, func(t *testing.T) {
			if _, err := cri.New(fake.NewSimpleClientset(), test.options); err == nil {
				t.Fatal("New() error = nil")
			}
		})
	}
}

func writeEd25519Key(t *testing.T) (ed25519.PublicKey, string) {
	t.Helper()
	publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	privateDER, err := x509.MarshalPKCS8PrivateKey(privateKey)
	if err != nil {
		t.Fatal(err)
	}
	publicDER, err := x509.MarshalPKIXPublicKey(publicKey)
	if err != nil {
		t.Fatal(err)
	}
	privateFile := filepath.Join(t.TempDir(), "signing.key")
	if err := os.WriteFile(privateFile, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: privateDER}), 0o600); err != nil {
		t.Fatal(err)
	}
	publicFile := filepath.Join(filepath.Dir(privateFile), "signing.pub")
	if err := os.WriteFile(publicFile, pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: publicDER}), 0o644); err != nil {
		t.Fatal(err)
	}
	return publicKey, privateFile
}
