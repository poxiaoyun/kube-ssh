package nodetarget_test

import (
	"testing"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"xiaoshiai.cn/kube-ssh/pkg/node/target"
	"xiaoshiai.cn/kube-ssh/pkg/target"
)

func TestParseLocator(t *testing.T) {
	tests := []struct {
		input   string
		want    nodetarget.Locator
		wantOK  bool
		wantErr bool
	}{
		{input: "node+worker-1", want: nodetarget.Locator{NodeName: "worker-1"}, wantOK: true},
		{input: "node+worker.1.example.com", want: nodetarget.Locator{NodeName: "worker.1.example.com"}, wantOK: true},
		{input: "node+gpu-ops~worker-1", want: nodetarget.Locator{AccessName: "gpu-ops", NodeName: "worker-1"}, wantOK: true},
		{input: "node+gpu-ops~cn-hangzhou.192.168.1.10", want: nodetarget.Locator{AccessName: "gpu-ops", NodeName: "cn-hangzhou.192.168.1.10"}, wantOK: true},
		{input: "node+", wantOK: true, wantErr: true},
		{input: "node+~worker-1", wantOK: true, wantErr: true},
		{input: "node+gpu-ops~", wantOK: true, wantErr: true},
		{input: "node+a~b~c", wantOK: true, wantErr: true},
		{input: "node", wantOK: false},
		{input: "node.team.access", wantOK: false},
		{input: "default.nginx~pod-0", wantOK: false},
	}
	for _, tc := range tests {
		got, ok, err := nodetarget.ParseLocator(tc.input)
		if ok != tc.wantOK {
			t.Errorf("ParseLocator(%q) ok = %v, want %v", tc.input, ok, tc.wantOK)
		}
		if (err != nil) != tc.wantErr {
			t.Errorf("ParseLocator(%q) err = %v, wantErr %v", tc.input, err, tc.wantErr)
		}
		if got != tc.want {
			t.Errorf("ParseLocator(%q) = %+v, want %+v", tc.input, got, tc.want)
		}
	}
}

func TestBindAndParse(t *testing.T) {
	node := &corev1.Node{
		ObjectMeta: metav1.ObjectMeta{Name: "worker-1", UID: types.UID("uid-1")},
		Status: corev1.NodeStatus{
			Conditions: []corev1.NodeCondition{{Type: corev1.NodeReady, Status: corev1.ConditionTrue}},
			Addresses:  []corev1.NodeAddress{{Type: corev1.NodeInternalIP, Address: "10.0.0.10"}},
		},
	}
	tgt, err := nodetarget.Bind(node)
	if err != nil {
		t.Fatalf("Bind() error = %v", err)
	}
	binding, err := nodetarget.Parse(tgt)
	if err != nil {
		t.Fatalf("Parse() error = %v", err)
	}
	if binding.Name != "worker-1" || binding.UID != "uid-1" || binding.InternalIP != "10.0.0.10" {
		t.Fatalf("Parse() = %+v", binding)
	}

	if _, err := nodetarget.Parse(&target.Target{Kind: target.KindPod}); err == nil {
		t.Fatalf("Parse(KindPod) succeeded, want error")
	}
}
