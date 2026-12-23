package gateway

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"net"
	"testing"
	"time"

	cryptossh "golang.org/x/crypto/ssh"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/tools/cache"
	sshv1 "xiaoshiai.cn/kube-ssh/apis/ssh/v1"
	"xiaoshiai.cn/kube-ssh/pkg/accesspolicy"
	"xiaoshiai.cn/kube-ssh/pkg/audit"
	"xiaoshiai.cn/kube-ssh/pkg/authn"
	"xiaoshiai.cn/kube-ssh/pkg/authz"
	"xiaoshiai.cn/kube-ssh/pkg/backend"
	"xiaoshiai.cn/kube-ssh/pkg/ioproxy"
	"xiaoshiai.cn/kube-ssh/pkg/node/access"
	"xiaoshiai.cn/kube-ssh/pkg/node/target"
	"xiaoshiai.cn/kube-ssh/pkg/sshprotocol"
	"xiaoshiai.cn/kube-ssh/pkg/sshproxy"
	"xiaoshiai.cn/kube-ssh/pkg/target"
)

func TestExternalTargetUsesSSHProtocolProxy(t *testing.T) {
	upstreamAddress := startExternalExecServer(t)
	connector := externalConnectionConnectorFunc(func(context.Context, *target.Target) (*sshproxy.Connection, error) {
		conn, err := net.Dial("tcp", upstreamAddress)
		if err != nil {
			return nil, err
		}
		sshConn, channels, requests, err := cryptossh.NewClientConn(conn, upstreamAddress, &cryptossh.ClientConfig{
			User:            "jovyan",
			HostKeyCallback: cryptossh.InsecureIgnoreHostKey(),
		})
		if err != nil {
			_ = conn.Close()
			return nil, err
		}
		return &sshproxy.Connection{Conn: sshConn, Channels: channels, Requests: requests}, nil
	})
	authenticator, err := authn.NewStaticPasswordAuthenticator([]authn.PasswordEntry{{Subject: "alice", Password: "secret"}})
	if err != nil {
		t.Fatal(err)
	}
	access := &sshv1.Access{ObjectMeta: metav1.ObjectMeta{Namespace: "default", Name: "nginx", UID: "uid", Generation: 1}}
	tgt := target.NewExternal(access.Namespace, access.Name, "main", string(access.UID), access.Generation)
	recorder := &eventRecorder{}
	opts := NewDefaultOptions()
	opts.ListenAddress = freeTCPAddress(t)
	ctx, cancel := context.WithCancel(context.Background())
	errCh := make(chan error, 1)
	go func() {
		errCh <- RunWithDependencies(ctx, opts, Dependencies{
			Authenticator: authenticator,
			Authorizer: authz.Chain{
				accesspolicy.NewAuthorizer(accesspolicy.NewMemoryStore(access), accesspolicy.AuthorizerOptions{
					Defaults: accesspolicy.CapabilityDefaults{
						Allow: accessCapabilities(opts.Policy.Defaults.Capabilities),
					},
				}),
				authz.AllowAll{},
			},
			Resolver:      &captureResolver{target: tgt},
			AccessPolicy:  fakeAccessPolicyGetter{access: access},
			SSHProxy:      connector,
			AuditRecorder: recorder,
		})
	}()
	defer stopTestServer(t, cancel, errCh)

	client := dialTestSSH(t, opts.ListenAddress)
	defer client.Close()
	session, err := client.NewSession()
	if err != nil {
		t.Fatalf("NewSession() error = %v", err)
	}
	output, err := session.Output("whoami")
	if err != nil {
		t.Fatalf("Output() error = %v", err)
	}
	if got, want := string(output), "external-upstream\n"; got != want {
		t.Fatalf("Output() = %q, want %q", got, want)
	}
	auditCtx, auditCancel := context.WithTimeout(context.Background(), time.Second)
	defer auditCancel()
	events, auditRecorded := recorder.Wait(auditCtx, func(events []audit.Event) bool {
		for _, event := range events {
			if event.Type == "operation.end" && event.Target != nil && event.Target.Endpoint == "main" {
				return true
			}
		}
		return false
	})
	if !auditRecorded {
		t.Fatalf("external endpoint was not recorded in operation audit: %+v", events)
	}
	ok, _, err := client.SendRequest("vendor-extension@example.com", true, []byte("opaque"))
	if err != nil {
		t.Fatalf("SendRequest() error = %v", err)
	}
	if ok {
		t.Fatal("default policy allowed an unknown SSH extension")
	}
}

type externalConnectionConnectorFunc func(ctx context.Context, tgt *target.Target) (*sshproxy.Connection, error)

func (f externalConnectionConnectorFunc) Connect(ctx context.Context, tgt *target.Target) (*sshproxy.Connection, error) {
	return f(ctx, tgt)
}

func startExternalExecServer(t *testing.T) string {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	_, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := cryptossh.NewSignerFromKey(privateKey)
	if err != nil {
		t.Fatal(err)
	}
	config := &cryptossh.ServerConfig{NoClientAuth: true}
	config.AddHostKey(signer)
	go func() {
		conn, acceptErr := listener.Accept()
		if acceptErr != nil {
			return
		}
		serverConn, channels, requests, handshakeErr := cryptossh.NewServerConn(conn, config)
		if handshakeErr != nil {
			_ = conn.Close()
			return
		}
		defer serverConn.Close()
		go func() {
			for request := range requests {
				if request.WantReply {
					_ = request.Reply(true, nil)
				}
			}
		}()
		for newChannel := range channels {
			if newChannel.ChannelType() != "session" {
				_ = newChannel.Reject(cryptossh.UnknownChannelType, "unsupported")
				continue
			}
			channel, channelRequests, acceptErr := newChannel.Accept()
			if acceptErr != nil {
				continue
			}
			go func() {
				defer channel.Close()
				for request := range channelRequests {
					if request.Type != "exec" {
						if request.WantReply {
							_ = request.Reply(false, nil)
						}
						continue
					}
					if request.WantReply {
						_ = request.Reply(true, nil)
					}
					_, _ = channel.Write([]byte("external-upstream\n"))
					_, _ = channel.SendRequest("exit-status", false, cryptossh.Marshal(struct{ Status uint32 }{Status: 0}))
					return
				}
			}()
		}
	}()
	return listener.Addr().
		String()
}

func TestConnectionOperationSpecMapsSSHExtensionPaths(t *testing.T) {
	pod := &target.Target{
		Kind: target.KindPod,
		Options: []target.Option{
			{Key: "namespaces", Value: "default"},
			{Key: "pods", Value: "app"},
			{Key: "containers", Value: "main"},
		},
	}
	x11Spec := connectionOperationSpec(&operationContext{target: pod}, sshprotocol.Operation{
		ChannelType: sshprotocol.ChannelSession,
		RequestType: sshprotocol.RequestX11,
	})
	if x11Spec.capability != authz.CapabilityX11Forward || x11Spec.name != "x11_forward" {
		t.Fatalf("pod x11 request spec = %+v", x11Spec)
	}
	if want := pod.String() + "/x11-forward"; x11Spec.attrs.Path != want {
		t.Fatalf("x11 path = %q, want %q", x11Spec.attrs.Path, want)
	}

	spec := connectionOperationSpec(&operationContext{target: pod}, sshprotocol.Operation{
		ChannelType: sshprotocol.ChannelSession,
		RequestType: "custom-req@example.test",
	})
	if spec.capability != authz.CapabilitySSHExtension || spec.name != "ssh_extension" {
		t.Fatalf("pod extension request spec = %+v", spec)
	}
	if want := pod.String() + "/channels/session/requests/custom-req@example.test"; spec.attrs.Path != want {
		t.Fatalf("path = %q, want %q", spec.attrs.Path, want)
	}
	if got := spec.attrs.Extra["request_type"]; len(got) != 1 || got[0] != "custom-req@example.test" {
		t.Fatalf("request_type extra = %#v", got)
	}

	spec = connectionOperationSpec(&operationContext{target: pod}, sshprotocol.Operation{
		ChannelType: sshprotocol.ChannelSession,
		RequestType: sshprotocol.RequestSubsystem,
		Subsystem:   "wayland@xiaoshiai.cn",
	})
	if want := pod.String() + "/channels/session/requests/subsystem/subsystems/wayland@xiaoshiai.cn"; spec.attrs.Path != want {
		t.Fatalf("subsystem path = %q, want %q", spec.attrs.Path, want)
	}

}

type fakeNodeBackend struct {
	execOutput string
}

func (f *fakeNodeBackend) Exec(_ context.Context, req backend.ExecRequest) (int, error) {
	_, err := req.Stdout.Write([]byte(f.execOutput))
	return 0, err
}

func (f *fakeNodeBackend) PortForward(context.Context, backend.PortForwardRequest) (ioproxy.HalfCloser, error) {
	return nil, context.Canceled
}

func (f *fakeNodeBackend) ExecHelper(context.Context, backend.HelperExecRequest) (int, error) {
	return 1, context.Canceled
}

type staticNodeAllowAuthorizer struct{}

func (staticNodeAllowAuthorizer) Authorize(_ context.Context, req authz.Request) (authz.Decision, string, error) {
	for _, r := range req.Attributes.Resources {
		if r.Resource == "targets" && r.Name == target.KindNode {
			return authz.DecisionAllow, "", nil
		}
	}
	return authz.DecisionNoOpinion, "", nil
}

func TestNodeTargetEndToEndAndGuards(t *testing.T) {
	authenticator, err := authn.NewStaticPasswordAuthenticator([]authn.PasswordEntry{{Subject: "ops", Password: "secret"}})
	if err != nil {
		t.Fatal(err)
	}
	tgt := target.NewNode("worker-1", "uid-1", "10.0.0.10")

	t.Run("disabled rejects node locator during auth", func(t *testing.T) {
		opts := NewDefaultOptions()
		opts.ListenAddress = freeTCPAddress(t)
		opts.NodeSSH.Enabled = false
		ctx, cancel := context.WithCancel(context.Background())
		errCh := make(chan error, 1)
		go func() {
			errCh <- RunWithDependencies(ctx, opts, Dependencies{
				Authenticator:     authenticator,
				NodeAuthenticator: authenticator,
				Authorizer:        staticNodeAllowAuthorizer{},
				Resolver:          &captureResolver{target: tgt},
				AccessPolicy:      accesspolicy.NewMemoryStore(),
				NodeBackend:       &fakeNodeBackend{execOutput: "host-ok\n"},
				AuditRecorder:     &eventRecorder{},
			})
		}()
		defer stopTestServer(t, cancel, errCh)

		_, err := dialTestSSHAs(opts.ListenAddress, "node+worker-1", "secret")
		if err == nil {
			t.Fatal("SSH dial succeeded when NodeSSH is disabled")
		}
	})

	t.Run("enabled executes on node backend disables extensions and records node audit", func(t *testing.T) {
		recorder := &eventRecorder{}
		opts := NewDefaultOptions()
		opts.ListenAddress = freeTCPAddress(t)
		opts.NodeSSH.Enabled = true
		ctx, cancel := context.WithCancel(context.Background())
		errCh := make(chan error, 1)
		go func() {
			errCh <- RunWithDependencies(ctx, opts, Dependencies{
				Authenticator:     authenticator,
				NodeAuthenticator: authenticator,
				Authorizer: authz.Chain{
					accesspolicy.NewAuthorizer(accesspolicy.NewMemoryStore(), accesspolicy.AuthorizerOptions{}),
					staticNodeAllowAuthorizer{},
				},
				Resolver:      &captureResolver{target: tgt},
				AccessPolicy:  accesspolicy.NewMemoryStore(),
				NodeBackend:   &fakeNodeBackend{execOutput: "host-ok\n"},
				AuditRecorder: recorder,
			})
		}()
		defer stopTestServer(t, cancel, errCh)

		client := waitDialTestSSHAs(t, opts.ListenAddress, "node+worker-1", "secret")
		defer client.Close()

		session, err := client.NewSession()
		if err != nil {
			t.Fatalf("NewSession() error = %v", err)
		}
		out, err := session.Output("uname -a")
		if err != nil {
			t.Fatalf("Output() error = %v", err)
		}
		if string(out) != "host-ok\n" {
			t.Fatalf("output = %q, want host-ok\\n", string(out))
		}
		if _, _, err := client.OpenChannel("custom-ext@example.test", nil); err == nil {
			t.Fatal("OpenChannel() succeeded for disabled node extensions")
		}

		var sawNodeAudit bool
		for _, ev := range recorder.Events() {
			if ev.Target != nil && ev.Target.Kind == target.KindNode && ev.Target.Name == "worker-1" {
				sawNodeAudit = true
				break
			}
		}
		if !sawNodeAudit {
			t.Fatalf("missing node target in audit events: %+v", recorder.Events())
		}
	})
}

func dialTestSSHAs(address, user, password string) (*cryptossh.Client, error) {
	return cryptossh.Dial("tcp", address, &cryptossh.ClientConfig{
		User:            user,
		Auth:            []cryptossh.AuthMethod{cryptossh.Password(password)},
		HostKeyCallback: cryptossh.InsecureIgnoreHostKey(),
		Timeout:         time.Second,
	})
}

func waitDialTestSSHAs(t *testing.T, address, user, password string) *cryptossh.Client {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	var lastErr error
	for time.Now().Before(deadline) {
		client, err := dialTestSSHAs(address, user, password)
		if err == nil {
			return client
		}
		lastErr = err
		time.Sleep(15 * time.Millisecond)
	}
	t.Fatalf("dial %s as %s failed: %v", address, user, lastErr)
	return nil
}

type mapNodeLister map[string]*corev1.Node

func (m mapNodeLister) Get(name string) (*corev1.Node, error) {
	n, ok := m[name]
	if !ok {
		return nil, apierrors.NewNotFound(schema.GroupResource{Resource: "nodes"}, name)
	}
	return n, nil
}

func TestNodeAccessEndToEnd(t *testing.T) {
	na := &sshv1.NodeAccess{
		ObjectMeta: metav1.ObjectMeta{Name: "gpu-ops"},
		Spec: sshv1.NodeAccessSpec{
			NodeSelector: map[string]string{"role": "gpu"},
			Credentials: []sshv1.NodeAccessCredential{
				{
					Username:  "alice",
					Passwords: []string{"alice-token"},
					Capabilities: sshv1.CapabilityPolicy{
						Allow: []sshv1.Capability{sshv1.CapabilityExec},
					},
				},
			},
		},
	}
	naIdx := cache.NewIndexer(cache.MetaNamespaceKeyFunc, cache.Indexers{})
	if err := naIdx.Add(na); err != nil {
		t.Fatal(err)
	}
	naCache := nodeaccess.NewPolicyCache(naIdx, cache.NewIndexer(cache.MetaNamespaceKeyFunc, cache.Indexers{}), "")
	nodes := mapNodeLister{
		"worker-1": &corev1.Node{
			ObjectMeta: metav1.ObjectMeta{Name: "worker-1", UID: types.UID("uid-1"), Labels: map[string]string{"role": "gpu"}},
			Status: corev1.NodeStatus{
				Conditions: []corev1.NodeCondition{{Type: corev1.NodeReady, Status: corev1.ConditionTrue}},
				Addresses:  []corev1.NodeAddress{{Type: corev1.NodeInternalIP, Address: "10.0.0.10"}},
			},
		},
		"worker-2": &corev1.Node{
			ObjectMeta: metav1.ObjectMeta{Name: "worker-2", UID: types.UID("uid-2"), Labels: map[string]string{"role": "cpu"}},
			Status: corev1.NodeStatus{
				Conditions: []corev1.NodeCondition{{Type: corev1.NodeReady, Status: corev1.ConditionTrue}},
				Addresses:  []corev1.NodeAddress{{Type: corev1.NodeInternalIP, Address: "10.0.0.11"}},
			},
		},
	}

	opts := NewDefaultOptions()
	opts.ListenAddress = freeTCPAddress(t)
	opts.NodeSSH.Enabled = true
	recorder := &eventRecorder{}
	ctx, cancel := context.WithCancel(context.Background())
	errCh := make(chan error, 1)
	go func() {
		errCh <- RunWithDependencies(ctx, opts, Dependencies{
			Authenticator:           authn.NewChain(),
			NodeAuthenticator:       authn.NewChain(),
			NodeAccessAuthenticator: nodeaccess.NewAuthenticator(naCache),
			Authorizer: authz.Chain{
				accesspolicy.NewAuthorizer(accesspolicy.NewMemoryStore(), accesspolicy.AuthorizerOptions{}),
				nodeaccess.NewAuthorizer(naCache, nodes, accesspolicy.CapabilityDefaults{}),
			},
			Resolver: &routingResolver{
				node:       nodetarget.NewResolver(nodes),
				nodeAccess: nodeaccess.NewResolver(naCache, nodes),
				access:     &captureResolver{},
			},
			AccessPolicy:     accesspolicy.NewMemoryStore(),
			NodeAccessPolicy: naCache,
			NodeBackend:      &fakeNodeBackend{execOutput: "gpu-host\n"},
			AuditRecorder:    recorder,
		})
	}()
	defer stopTestServer(t, cancel, errCh)

	// Allowed GPU node succeeds with exec.
	client := waitDialTestSSHAs(t, opts.ListenAddress, "node+gpu-ops~worker-1", "alice-token")
	defer client.Close()
	session, err := client.NewSession()
	if err != nil {
		t.Fatalf("NewSession() error = %v", err)
	}
	out, err := session.Output("nvidia-smi")
	if err != nil || string(out) != "gpu-host\n" {
		t.Fatalf("Output() = (%q, %v), want gpu-host\\n", string(out), err)
	}

	// Disallowed CPU node is rejected during target resolution.
	if _, err := dialTestSSHAs(opts.ListenAddress, "node+gpu-ops~worker-2", "alice-token"); err == nil {
		t.Fatal("dial to non-matching CPU node succeeded, want rejection")
	}

	// Non-existent NodeAccess is rejected during authentication.
	if _, err := dialTestSSHAs(opts.ListenAddress, "node+missing~worker-1", "alice-token"); err == nil {
		t.Fatal("dial to missing NodeAccess succeeded, want rejection")
	}
}
