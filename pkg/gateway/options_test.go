package gateway

import "testing"

func TestDefaultCapabilitiesExcludeX11Forward(t *testing.T) {
	opts := NewDefaultOptions()
	for _, capability := range opts.Policy.Defaults.Capabilities {
		if capability == "x11_forward" {
			t.Fatal("default capabilities include x11_forward")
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
}
