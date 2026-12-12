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
