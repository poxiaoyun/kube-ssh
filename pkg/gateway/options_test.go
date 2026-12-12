package gateway

import "testing"

func TestDefaultOptionsExcludeSSHExtension(t *testing.T) {
	opts := NewDefaultOptions()
	for _, capability := range opts.Policy.Defaults.Capabilities {
		if capability == "ssh_extension" {
			t.Fatal("default capabilities include ssh_extension")
		}
	}
	foundWildcard := false
	for _, capability := range opts.Policy.Limits.Capabilities {
		if capability == "*" {
			foundWildcard = true
		}
	}
	if !foundWildcard {
		t.Fatal("default limits do not include wildcard")
	}
	if opts.Extension.MaxOutboundStreams != 64 {
		t.Fatalf("default max outbound streams = %d, want 64", opts.Extension.MaxOutboundStreams)
	}
	if len(opts.Extension.EnvOverrides) != 2 || opts.Extension.EnvOverrides[0] != "DISPLAY" || opts.Extension.EnvOverrides[1] != "XAUTHORITY" {
		t.Fatalf("default extension env overrides = %#v", opts.Extension.EnvOverrides)
	}
}
