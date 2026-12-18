package nodehost_test

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/kubernetes/fake"
	"xiaoshiai.cn/kube-ssh/pkg/backend"
	"xiaoshiai.cn/kube-ssh/pkg/backend/nodehost"
	"xiaoshiai.cn/kube-ssh/pkg/node/client"
	"xiaoshiai.cn/kube-ssh/pkg/target"
)

func newTestNodeClient(t *testing.T, port int) *nodeclient.Client {
	t.Helper()
	tokenFile := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(tokenFile, []byte("test-token"), 0o600); err != nil {
		t.Fatal(err)
	}
	nc, err := nodeclient.New(nodeclient.Options{
		Port:       port,
		ServerName: "kube-ssh-node",
		CAFile:     tokenFile,
		Auth: nodeclient.AuthOptions{
			Mode: nodeclient.AuthModeOIDC,
			OIDC: nodeclient.OIDCAuthOptions{TokenFile: tokenFile},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	return nc
}

func TestBackendRejectsChangedOrUnavailableNode(t *testing.T) {
	liveNode := &corev1.Node{
		ObjectMeta: metav1.ObjectMeta{Name: "worker-1", UID: types.UID("uid-new")},
		Status: corev1.NodeStatus{
			Conditions: []corev1.NodeCondition{{Type: corev1.NodeReady, Status: corev1.ConditionTrue}},
			Addresses:  []corev1.NodeAddress{{Type: corev1.NodeInternalIP, Address: "10.0.0.20"}},
		},
	}
	notReadyNode := &corev1.Node{
		ObjectMeta: metav1.ObjectMeta{Name: "worker-2", UID: types.UID("uid-2")},
		Status: corev1.NodeStatus{
			Conditions: []corev1.NodeCondition{{Type: corev1.NodeReady, Status: corev1.ConditionFalse}},
			Addresses:  []corev1.NodeAddress{{Type: corev1.NodeInternalIP, Address: "10.0.0.21"}},
		},
	}
	b := nodehost.NewBackend(fake.NewSimpleClientset(liveNode, notReadyNode), newTestNodeClient(t, 10443))

	t.Run("replaced UID", func(t *testing.T) {
		_, err := b.Exec(context.Background(), backend.ExecRequest{Target: target.NewNode("worker-1", "uid-old", "10.0.0.20")})
		if !apierrors.IsConflict(err) || !strings.Contains(err.Error(), "was replaced") {
			t.Fatalf("Exec() error = %v, want Conflict replacement", err)
		}
	})

	t.Run("changed InternalIP", func(t *testing.T) {
		_, err := b.Exec(context.Background(), backend.ExecRequest{Target: target.NewNode("worker-1", "uid-new", "10.0.0.10")})
		if !apierrors.IsConflict(err) || !strings.Contains(err.Error(), "address changed") {
			t.Fatalf("Exec() error = %v, want Conflict address changed", err)
		}
	})

	t.Run("not ready", func(t *testing.T) {
		_, err := b.Exec(context.Background(), backend.ExecRequest{Target: target.NewNode("worker-2", "uid-2", "10.0.0.21")})
		if !apierrors.IsServiceUnavailable(err) {
			t.Fatalf("Exec() error = %v, want ServiceUnavailable", err)
		}
	})

	t.Run("missing node", func(t *testing.T) {
		_, err := b.Exec(context.Background(), backend.ExecRequest{Target: target.NewNode("worker-missing", "uid-3", "10.0.0.22")})
		if !apierrors.IsNotFound(err) {
			t.Fatalf("Exec() error = %v, want NotFound", err)
		}
	})
}
