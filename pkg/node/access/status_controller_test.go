package nodeaccess_test

import (
	"context"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	corelisters "k8s.io/client-go/listers/core/v1"
	"k8s.io/client-go/tools/cache"
	sshv1 "xiaoshiai.cn/kube-ssh/apis/ssh/v1"
	"xiaoshiai.cn/kube-ssh/pkg/node/access"
)

func TestStatusControllerReconcilesReadyAndInvalidStates(t *testing.T) {
	validNA := &sshv1.NodeAccess{
		ObjectMeta: metav1.ObjectMeta{Name: "gpu-ops", Generation: 2},
		Spec: sshv1.NodeAccessSpec{
			NodeSelector: map[string]string{"role": "gpu"},
			Credentials: []sshv1.NodeAccessCredential{
				{Username: "alice", Passwords: []string{"pw-1"}},
			},
		},
	}
	invalidNA := &sshv1.NodeAccess{
		ObjectMeta: metav1.ObjectMeta{Name: "broken-ops", Generation: 1},
		Spec: sshv1.NodeAccessSpec{
			NodeNames: []string{"worker-1"},
			Credentials: []sshv1.NodeAccessCredential{
				{Username: "alice", Passwords: []string{"same-pw"}},
				{Username: "bob", Passwords: []string{"same-pw"}},
			},
		},
	}
	nodeIdx := cache.NewIndexer(cache.MetaNamespaceKeyFunc, cache.Indexers{})
	if err := nodeIdx.Add(&corev1.Node{
		ObjectMeta: metav1.ObjectMeta{Name: "worker-1", UID: types.UID("uid-1"), Labels: map[string]string{"role": "gpu"}},
		Status: corev1.NodeStatus{
			Conditions: []corev1.NodeCondition{{Type: corev1.NodeReady, Status: corev1.ConditionTrue}},
			Addresses:  []corev1.NodeAddress{{Type: corev1.NodeInternalIP, Address: "10.0.0.10"}},
		},
	}); err != nil {
		t.Fatal(err)
	}
	pc := newTestCache(t, []*sshv1.NodeAccess{validNA, invalidNA}, nil)

	updates := make(chan *sshv1.NodeAccess, 4)
	ctrl := nodeaccess.NewStatusController(
		pc,
		corelisters.NewNodeLister(nodeIdx),
		func(_ context.Context, na *sshv1.NodeAccess) (*sshv1.NodeAccess, error) {
			updates <- na.DeepCopy()
			return na, nil
		},
		[]sshv1.AccessStatusEndpoint{{Address: "ssh.example.com:2222"}},
	)

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	ctrl.Start(ctx)

	got := map[string]*sshv1.NodeAccess{}
	deadline := time.After(3 * time.Second)
	for len(got) < 2 {
		select {
		case updated := <-updates:
			got[updated.Name] = updated
		case <-deadline:
			t.Fatalf("timed out waiting for status updates, got %d", len(got))
		}
	}

	gpu := got["gpu-ops"]
	if gpu.Status.MatchedNodes != 1 || gpu.Status.ObservedGeneration != 2 {
		t.Fatalf("gpu-ops status = %+v, want MatchedNodes=1 ObservedGeneration=2", gpu.Status)
	}
	if len(gpu.Status.Endpoints) != 1 || gpu.Status.Endpoints[0].Username != "node+gpu-ops~<node>" {
		t.Fatalf("gpu-ops endpoints = %+v", gpu.Status.Endpoints)
	}
	for _, cond := range gpu.Status.Conditions {
		if cond.LastTransitionTime.IsZero() {
			t.Fatalf("condition %s missing LastTransitionTime", cond.Type)
		}
		if cond.Status != metav1.ConditionTrue {
			t.Fatalf("gpu-ops condition %s = %s, want True", cond.Type, cond.Status)
		}
	}

	broken := got["broken-ops"]
	for _, cond := range broken.Status.Conditions {
		if cond.Type == sshv1.AccessConditionValid && cond.Status != metav1.ConditionFalse {
			t.Fatalf("broken-ops Valid = %s, want False", cond.Status)
		}
		if cond.Type == sshv1.AccessConditionReady && cond.Status != metav1.ConditionFalse {
			t.Fatalf("broken-ops Ready = %s, want False", cond.Status)
		}
	}
}
