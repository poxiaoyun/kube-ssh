package nodeaccess_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"strings"
	"testing"

	cryptossh "golang.org/x/crypto/ssh"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/tools/cache"
	sshv1 "xiaoshiai.cn/kube-ssh/apis/ssh/v1"
	"xiaoshiai.cn/kube-ssh/pkg/accesspolicy"
	"xiaoshiai.cn/kube-ssh/pkg/authn"
	"xiaoshiai.cn/kube-ssh/pkg/authz"
	"xiaoshiai.cn/kube-ssh/pkg/node/access"
	"xiaoshiai.cn/kube-ssh/pkg/target"
)

type fakeNodeLister map[string]*corev1.Node

func (f fakeNodeLister) Get(name string) (*corev1.Node, error) {
	n, ok := f[name]
	if !ok {
		return nil, apierrors.NewNotFound(schema.GroupResource{Resource: "nodes"}, name)
	}
	return n, nil
}

func newTestCache(t *testing.T, accesses []*sshv1.NodeAccess, secrets []*corev1.Secret) *nodeaccess.PolicyCache {
	t.Helper()
	naIdx := cache.NewIndexer(cache.MetaNamespaceKeyFunc, cache.Indexers{})
	for _, na := range accesses {
		if err := naIdx.Add(na); err != nil {
			t.Fatal(err)
		}
	}
	secIdx := cache.NewIndexer(cache.MetaNamespaceKeyFunc, cache.Indexers{})
	for _, s := range secrets {
		if err := secIdx.Add(s); err != nil {
			t.Fatal(err)
		}
	}
	return nodeaccess.NewPolicyCache(naIdx, secIdx, "")
}

func TestPolicyCacheAuthResolverAndAuthorizer(t *testing.T) {
	pubRaw, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pub, err := cryptossh.NewPublicKey(pubRaw)
	if err != nil {
		t.Fatal(err)
	}
	authKeyLine := strings.TrimSpace(string(cryptossh.MarshalAuthorizedKey(pub)))

	secret := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Namespace: "kube-ssh", Name: "ops-keys"},
		Data:       map[string][]byte{"alice.pub": []byte(authKeyLine)},
	}
	na := &sshv1.NodeAccess{
		ObjectMeta: metav1.ObjectMeta{Name: "gpu-ops"},
		Spec: sshv1.NodeAccessSpec{
			NodeSelector: map[string]string{"role": "gpu"},
			Credentials: []sshv1.NodeAccessCredential{
				{
					Username:       "alice",
					Groups:         []string{"ops"},
					Passwords:      []string{"pw-alice"},
					PublicKeysFrom: []sshv1.SecretKeyRef{{Namespace: "kube-ssh", Name: "ops-keys", Key: "alice.pub"}},
					Capabilities: sshv1.CapabilityPolicy{
						Allow: []sshv1.Capability{sshv1.CapabilityShell, sshv1.CapabilitySFTP},
					},
				},
			},
		},
	}
	pc := newTestCache(t, []*sshv1.NodeAccess{na}, []*corev1.Secret{secret})
	if err := pc.Validate(na); err != nil {
		t.Fatalf("Validate() error = %v", err)
	}

	// Authenticate by password and public key via SecretRef.
	auth := nodeaccess.NewAuthenticator(pc)
	info, err := auth.AuthenticateBasic(context.Background(), "node+gpu-ops~worker-1", "pw-alice")
	if err != nil || info.User.Name != "alice" || info.Method != authn.MethodNodeAccessPassword || info.AccessCredential != "alice" {
		t.Fatalf("AuthenticateBasic() = (%+v, %v)", info, err)
	}
	pkInfo, err := auth.AuthenticatePublicKey(context.Background(), "node+gpu-ops~worker-1", pub)
	if err != nil || pkInfo.User.Name != "alice" || pkInfo.Method != authn.MethodNodeAccessPublicKey {
		t.Fatalf("AuthenticatePublicKey() = (%+v, %v)", pkInfo, err)
	}

	// Resolver enforces nodeSelector allowlist.
	gpuNode := &corev1.Node{
		ObjectMeta: metav1.ObjectMeta{Name: "worker-1", UID: types.UID("uid-1"), Labels: map[string]string{"role": "gpu"}},
		Status: corev1.NodeStatus{
			Conditions: []corev1.NodeCondition{{Type: corev1.NodeReady, Status: corev1.ConditionTrue}},
			Addresses:  []corev1.NodeAddress{{Type: corev1.NodeInternalIP, Address: "10.0.0.10"}},
		},
	}
	cpuNode := &corev1.Node{
		ObjectMeta: metav1.ObjectMeta{Name: "worker-2", UID: types.UID("uid-2"), Labels: map[string]string{"role": "cpu"}},
		Status: corev1.NodeStatus{
			Conditions: []corev1.NodeCondition{{Type: corev1.NodeReady, Status: corev1.ConditionTrue}},
			Addresses:  []corev1.NodeAddress{{Type: corev1.NodeInternalIP, Address: "10.0.0.11"}},
		},
	}
	nodes := fakeNodeLister{"worker-1": gpuNode, "worker-2": cpuNode}
	resolver := nodeaccess.NewResolver(pc, nodes)

	tgt, err := resolver.Resolve(context.Background(), target.ResolveInput{SSHUser: "node+gpu-ops~worker-1"})
	if err != nil {
		t.Fatalf("Resolve(gpuNode) error = %v", err)
	}
	if tgt.Node == nil || tgt.Node.NodeAccess != "gpu-ops" || tgt.Node.Name != "worker-1" {
		t.Fatalf("Resolve(gpuNode) = %+v", tgt)
	}
	if _, err := resolver.Resolve(context.Background(), target.ResolveInput{SSHUser: "node+gpu-ops~worker-2"}); err == nil {
		t.Fatal("Resolve(cpuNode) succeeded, want forbidden")
	}

	// Authorizer enforces credential capabilities and abstains on direct node.
	az := nodeaccess.NewAuthorizer(pc, nodes, accesspolicy.CapabilityDefaults{})
	dec, _, err := az.Authorize(context.Background(), authz.Request{
		NodeAccess:       "gpu-ops",
		AccessCredential: "alice",
		Attributes: authz.Attributes{
			Action: string(authz.CapabilityShell),
			Resources: []authz.AttributeResource{
				{Resource: "targets", Name: target.KindNode},
				{Resource: "nodes", Name: "worker-1"},
			},
		},
	})
	if err != nil || dec != authz.DecisionAllow {
		t.Fatalf("Authorize(shell) = (%q, %v), want Allow", dec, err)
	}
	dec, _, err = az.Authorize(context.Background(), authz.Request{
		NodeAccess:       "gpu-ops",
		AccessCredential: "alice",
		Attributes: authz.Attributes{
			Action: string(authz.CapabilityExec),
			Resources: []authz.AttributeResource{
				{Resource: "targets", Name: target.KindNode},
				{Resource: "nodes", Name: "worker-1"},
			},
		},
	})
	if err != nil || dec != authz.DecisionDeny {
		t.Fatalf("Authorize(exec) = (%q, %v), want Deny", dec, err)
	}
	dec, _, err = az.Authorize(context.Background(), authz.Request{
		Attributes: authz.Attributes{
			Action: string(authz.CapabilityShell),
			Resources: []authz.AttributeResource{
				{Resource: "targets", Name: target.KindNode},
				{Resource: "nodes", Name: "worker-1"},
			},
		},
	})
	if err != nil || dec != authz.DecisionNoOpinion {
		t.Fatalf("Authorize(direct node) = (%q, %v), want NoOpinion", dec, err)
	}
}
