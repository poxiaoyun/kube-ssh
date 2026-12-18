package nodetarget_test

import (
	"context"
	"testing"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"xiaoshiai.cn/kube-ssh/pkg/node/target"
	"xiaoshiai.cn/kube-ssh/pkg/target"
)

type fakeNodeLister map[string]*corev1.Node

func (f fakeNodeLister) Get(name string) (*corev1.Node, error) {
	node, ok := f[name]
	if !ok {
		return nil, apierrors.NewNotFound(schema.GroupResource{Resource: "nodes"}, name)
	}
	return node, nil
}

func TestResolver(t *testing.T) {
	readyNode := &corev1.Node{
		ObjectMeta: metav1.ObjectMeta{Name: "worker-1", UID: types.UID("uid-1")},
		Status: corev1.NodeStatus{
			Conditions: []corev1.NodeCondition{{Type: corev1.NodeReady, Status: corev1.ConditionTrue}},
			Addresses:  []corev1.NodeAddress{{Type: corev1.NodeInternalIP, Address: "10.0.0.11"}},
		},
	}
	notReadyNode := &corev1.Node{
		ObjectMeta: metav1.ObjectMeta{Name: "worker-2", UID: types.UID("uid-2")},
		Status: corev1.NodeStatus{
			Conditions: []corev1.NodeCondition{{Type: corev1.NodeReady, Status: corev1.ConditionFalse}},
			Addresses:  []corev1.NodeAddress{{Type: corev1.NodeInternalIP, Address: "10.0.0.12"}},
		},
	}
	noIPNode := &corev1.Node{
		ObjectMeta: metav1.ObjectMeta{Name: "worker-3", UID: types.UID("uid-3")},
		Status: corev1.NodeStatus{
			Conditions: []corev1.NodeCondition{{Type: corev1.NodeReady, Status: corev1.ConditionTrue}},
		},
	}
	resolver := nodetarget.NewResolver(fakeNodeLister{
		"worker-1": readyNode,
		"worker-2": notReadyNode,
		"worker-3": noIPNode,
	})

	tgt, err := resolver.Resolve(context.Background(), target.ResolveInput{SSHUser: "node+worker-1"})
	if err != nil {
		t.Fatalf("Resolve(worker-1) error = %v", err)
	}
	if tgt.Kind != target.KindNode || tgt.Node.Name != "worker-1" || tgt.Node.InternalIP != "10.0.0.11" {
		t.Fatalf("Resolve(worker-1) = %+v", tgt)
	}

	for _, user := range []string{"node+worker-2", "node+worker-3", "node+missing", "node+", "node"} {
		if _, err := resolver.Resolve(context.Background(), target.ResolveInput{SSHUser: user}); err == nil {
			t.Errorf("Resolve(%q) succeeded, want error", user)
		}
	}
}
