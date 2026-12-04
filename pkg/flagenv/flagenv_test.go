package flagenv_test

import (
	"testing"

	"github.com/spf13/pflag"
	"xiaoshiai.cn/kube-ssh/pkg/flagenv"
)

func TestLoadReadsScalarAndSlice(t *testing.T) {
	var address string
	var endpoints []string
	flags := pflag.NewFlagSet("test", pflag.ContinueOnError)
	flags.StringVar(&address, "listen-address", "", "")
	flags.StringArrayVar(&endpoints, "runtime-endpoint", nil, "")
	t.Setenv("LISTEN_ADDRESS", ":9999")
	t.Setenv("RUNTIME_ENDPOINT", "unix:///run/a.sock unix:///run/b.sock")

	if err := flagenv.Load(flags); err != nil {
		t.Fatalf("Load() error = %v", err)
	}
	if address != ":9999" {
		t.Fatalf("address = %q", address)
	}
	if len(endpoints) != 2 || endpoints[0] != "unix:///run/a.sock" || endpoints[1] != "unix:///run/b.sock" {
		t.Fatalf("endpoints = %v", endpoints)
	}
}

func TestLoadDoesNotOverrideExplicitFlags(t *testing.T) {
	var address string
	flags := pflag.NewFlagSet("test", pflag.ContinueOnError)
	flags.StringVar(&address, "listen-address", "", "")
	if err := flags.Set("listen-address", ":1111"); err != nil {
		t.Fatal(err)
	}
	t.Setenv("LISTEN_ADDRESS", ":9999")

	if err := flagenv.Load(flags); err != nil {
		t.Fatalf("Load() error = %v", err)
	}
	if address != ":1111" {
		t.Fatalf("address = %q, want explicit value", address)
	}
}

func TestLoadReportsInvalidSlice(t *testing.T) {
	var endpoints []string
	flags := pflag.NewFlagSet("test", pflag.ContinueOnError)
	flags.StringArrayVar(&endpoints, "runtime-endpoint", nil, "")
	t.Setenv("RUNTIME_ENDPOINT", "'unterminated")

	if err := flagenv.Load(flags); err == nil {
		t.Fatal("Load() error = nil")
	}
}
