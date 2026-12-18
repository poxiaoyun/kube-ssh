package nodehost_test

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"encoding/json"
	"encoding/pem"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/kubernetes/fake"
	certutil "k8s.io/client-go/util/cert"
	"k8s.io/client-go/util/keyutil"
	"xiaoshiai.cn/kube-ssh/pkg/backend"
	helperpkg "xiaoshiai.cn/kube-ssh/pkg/backend/helper"
	"xiaoshiai.cn/kube-ssh/pkg/backend/nodehost"
	"xiaoshiai.cn/kube-ssh/pkg/node"
	nodeclient "xiaoshiai.cn/kube-ssh/pkg/node/client"
	"xiaoshiai.cn/kube-ssh/pkg/target"
)

type fakeRunner struct {
	mu      sync.Mutex
	resizes []node.ResizeEvent
	run     func(ctx context.Context, opts node.RunOptions) (int, error)
}

func (f *fakeRunner) Check(context.Context) error { return nil }

func (f *fakeRunner) Run(ctx context.Context, opts node.RunOptions) (int, error) {
	if opts.Resize != nil {
		go func() {
			for ev := range opts.Resize {
				f.mu.Lock()
				f.resizes = append(f.resizes, ev)
				f.mu.Unlock()
			}
		}()
	}
	return f.run(ctx, opts)
}

type sliceSizeQueue struct {
	sizes []*backend.TerminalSize
	idx   int
}

func (q *sliceSizeQueue) Next() *backend.TerminalSize {
	if q.idx >= len(q.sizes) {
		return nil
	}
	s := q.sizes[q.idx]
	q.idx++
	return s
}

func startTestNodeHostServer(t *testing.T, nodeName string, runner node.HostRunner) (*nodehost.Backend, *corev1.Node) {
	t.Helper()
	dir := t.TempDir()
	helperBin := filepath.Join(dir, "kube-ssh-helper")
	if err := os.WriteFile(helperBin, []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	stagingDir := filepath.Join(dir, "staged")
	helperMgr := node.NewHostHelperManager(runner, helperBin, stagingDir)
	handler, err := node.NewHostHandler(nodeName, runner, helperMgr)
	if err != nil {
		t.Fatal(err)
	}

	mux := http.NewServeMux()
	mux.HandleFunc("POST /"+nodeclient.APIVersion+"/node/{nodeName}/exec", handler.HandleExec)
	mux.HandleFunc("POST /"+nodeclient.APIVersion+"/node/{nodeName}/helper/{capability}", handler.HandleHelper)
	mux.HandleFunc("POST /"+nodeclient.APIVersion+"/node/{nodeName}/portforward", handler.HandlePortForward)

	serverCert, serverKey := selfSignedServerCert(t)
	tlsCert, err := tls.X509KeyPair(serverCert, serverKey)
	if err != nil {
		t.Fatal(err)
	}
	caFile := filepath.Join(dir, "ca.crt")
	if err := os.WriteFile(caFile, serverCert, 0o600); err != nil {
		t.Fatal(err)
	}
	tokenFile := filepath.Join(dir, "token")
	if err := os.WriteFile(tokenFile, []byte("test-token"), 0o600); err != nil {
		t.Fatal(err)
	}

	srv := httptest.NewUnstartedServer(mux)
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{tlsCert}}
	srv.StartTLS()
	t.Cleanup(srv.Close)

	_, portStr, err := net.SplitHostPort(srv.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil {
		t.Fatal(err)
	}
	nc, err := nodeclient.New(nodeclient.Options{
		Port:       port,
		ServerName: "kube-ssh-node",
		CAFile:     caFile,
		Auth: nodeclient.AuthOptions{
			Mode: nodeclient.AuthModeOIDC,
			OIDC: nodeclient.OIDCAuthOptions{TokenFile: tokenFile},
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	nodeObj := &corev1.Node{
		ObjectMeta: metav1.ObjectMeta{Name: nodeName, UID: types.UID("uid-node-1")},
		Status: corev1.NodeStatus{
			Conditions: []corev1.NodeCondition{{Type: corev1.NodeReady, Status: corev1.ConditionTrue}},
			Addresses:  []corev1.NodeAddress{{Type: corev1.NodeInternalIP, Address: "127.0.0.1"}},
		},
	}
	return nodehost.NewBackend(fake.NewSimpleClientset(nodeObj), nc), nodeObj
}

func selfSignedServerCert(t *testing.T) ([]byte, []byte) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := certutil.NewSelfSignedCACert(certutil.Config{
		CommonName: "kube-ssh-node",
		AltNames: certutil.AltNames{
			DNSNames: []string{"kube-ssh-node"},
			IPs:      []net.IP{net.ParseIP("127.0.0.1")},
		},
	}, key)
	if err != nil {
		t.Fatal(err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der.Raw})
	keyPEM, err := keyutil.MarshalPrivateKeyToPEM(key)
	if err != nil {
		t.Fatal(err)
	}
	return certPEM, keyPEM
}

func TestBackendAndHandlerSPDYRoundTrip(t *testing.T) {
	runner := &fakeRunner{
		run: func(_ context.Context, opts node.RunOptions) (int, error) {
			if len(opts.Command) == 2 && opts.Command[1] == helperpkg.CommandVersion {
				data, _ := json.Marshal(helperpkg.CurrentManifest())
				_, _ = opts.Stdout.Write(data)
				return 0, nil
			}
			if opts.Command[0] == "fail42" {
				_, _ = io.WriteString(opts.Stderr, "boom\n")
				return 42, nil
			}
			if opts.TTY {
				_, _ = io.WriteString(opts.Stdout, "tty-ok")
				time.Sleep(30 * time.Millisecond)
				return 0, nil
			}
			in, _ := io.ReadAll(opts.Stdin)
			_, _ = opts.Stdout.Write(append([]byte("echo:"), in...))
			return 0, nil
		},
	}
	b, nodeObj := startTestNodeHostServer(t, "worker-1", runner)
	tgt := target.NewNode(nodeObj.Name, string(nodeObj.UID), "127.0.0.1")

	t.Run("exec stdin stdout", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		code, err := b.Exec(context.Background(), backend.ExecRequest{
			Target:  tgt,
			Command: []string{"cat"},
			Stdin:   strings.NewReader("hello-host"),
			Stdout:  &stdout,
			Stderr:  &stderr,
		})
		if err != nil || code != 0 {
			t.Fatalf("Exec() = (%d, %v), want (0, nil)", code, err)
		}
		if got := stdout.String(); got != "echo:hello-host" {
			t.Fatalf("stdout = %q, want echo:hello-host", got)
		}
	})

	t.Run("exec non-zero exit code and stderr", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		code, err := b.Exec(context.Background(), backend.ExecRequest{
			Target:  tgt,
			Command: []string{"fail42"},
			Stdout:  &stdout,
			Stderr:  &stderr,
		})
		if err != nil || code != 42 {
			t.Fatalf("Exec() = (%d, %v), want (42, nil)", code, err)
		}
		if got := stderr.String(); got != "boom\n" {
			t.Fatalf("stderr = %q, want boom", got)
		}
	})

	t.Run("exec TTY and resize", func(t *testing.T) {
		var stdout bytes.Buffer
		q := &sliceSizeQueue{sizes: []*backend.TerminalSize{{Width: 120, Height: 40}}}
		code, err := b.Exec(context.Background(), backend.ExecRequest{
			Target:            tgt,
			Command:           []string{"/bin/sh"},
			Stdout:            &stdout,
			TTY:               true,
			TerminalSizeQueue: q,
		})
		if err != nil || code != 0 {
			t.Fatalf("Exec(TTY) = (%d, %v), want (0, nil)", code, err)
		}
		if stdout.String() != "tty-ok" {
			t.Fatalf("stdout = %q, want tty-ok", stdout.String())
		}
		runner.mu.Lock()
		resizes := append([]node.ResizeEvent(nil), runner.resizes...)
		runner.mu.Unlock()
		if len(resizes) == 0 || resizes[0].Width != 120 || resizes[0].Height != 40 {
			t.Fatalf("resizes = %+v, want 120x40", resizes)
		}
	})

	t.Run("helper staging and execution", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		code, err := b.ExecHelper(context.Background(), backend.HelperExecRequest{
			StreamRequest: backend.StreamRequest{
				Target: tgt,
				Stdin:  strings.NewReader("sftp-data"),
				Stdout: &stdout,
				Stderr: &stderr,
			},
			Capability: helperpkg.CommandSFTP,
			Command:    []string{helperpkg.CommandSFTP},
		})
		if err != nil || code != 0 {
			t.Fatalf("ExecHelper() = (%d, %v), want (0, nil)", code, err)
		}
		if stdout.String() != "echo:sftp-data" {
			t.Fatalf("stdout = %q, want echo:sftp-data", stdout.String())
		}
	})

	t.Run("helper rejects exec-extension", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		_, err := b.ExecHelper(context.Background(), backend.HelperExecRequest{
			StreamRequest: backend.StreamRequest{Target: tgt, Stdout: &stdout, Stderr: &stderr},
			Capability:    helperpkg.CommandExecExtension,
			Command:       []string{helperpkg.CommandExecExtension},
		})
		if err == nil {
			t.Fatal("ExecHelper(exec-extension) succeeded, want error")
		}
	})

	t.Run("portforward to host loopback", func(t *testing.T) {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer ln.Close()
		go func() {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			defer conn.Close()
			_, _ = io.Copy(conn, conn)
		}()
		port := uint32(ln.Addr().(*net.TCPAddr).Port)
		stream, err := b.PortForward(context.Background(), backend.PortForwardRequest{Target: tgt, Port: port})
		if err != nil {
			t.Fatalf("PortForward() error = %v", err)
		}
		defer stream.Close()
		if _, err := io.WriteString(stream, "ping-host"); err != nil {
			t.Fatal(err)
		}
		if err := stream.CloseWrite(); err != nil {
			t.Fatal(err)
		}
		got, err := io.ReadAll(stream)
		if err != nil {
			t.Fatal(err)
		}
		if string(got) != "ping-host" {
			t.Fatalf("portforward echo = %q, want ping-host", string(got))
		}
	})
}
