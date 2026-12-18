package target_test

import (
	"testing"

	"xiaoshiai.cn/kube-ssh/pkg/target"
)

func TestTargetStringKeepsOptionOrder(t *testing.T) {
	tgt := target.Target{
		Kind: "example",
		Options: []target.Option{
			{Key: "zones", Value: "z1"},
			{Key: "units", Value: "app"},
			{Key: "names", Value: "nginx"},
			{Key: "scopes", Value: "default"},
		},
	}
	if got, want := tgt.String(), "example/zones/z1/units/app/names/nginx/scopes/default"; got != want {
		t.Fatalf("String() = %q, want %q", got, want)
	}
	if got, want := tgt.Option("names"), "nginx"; got != want {
		t.Fatalf("Option(%q) = %q, want %q", "names", got, want)
	}
}

func TestNewNode(t *testing.T) {
	tgt := target.NewNode("worker-1", "uid-1", "10.0.0.10")
	if got, want := tgt.Kind, target.KindNode; got != want {
		t.Fatalf("Kind = %q, want %q", got, want)
	}
	if got, want := tgt.String(), "node/nodes/worker-1"; got != want {
		t.Fatalf("String() = %q, want %q", got, want)
	}
	if tgt.Node == nil || tgt.Node.Name != "worker-1" || tgt.Node.UID != "uid-1" || tgt.Node.InternalIP != "10.0.0.10" {
		t.Fatalf("Node = %+v, want bound worker-1", tgt.Node)
	}
}
