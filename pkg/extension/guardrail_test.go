package extension_test

import (
	"strings"
	"testing"

	"xiaoshiai.cn/kube-ssh/pkg/extension"
	"xiaoshiai.cn/kube-ssh/pkg/sshprotocol"
)

func TestValidateEnvOverridesDenylistAndAllowlist(t *testing.T) {
	denied := []string{
		"LD_PRELOAD",
		"ld_preload",
		"LD_LIBRARY_PATH",
		"LD_AUDIT",
		"PATH",
		"HOME",
		"SHELL",
		"USER",
		"IFS",
		"SSH_AUTH_SOCK",
		"KUBERNETES_SERVICE_HOST",
		"kubernetes_port",
	}
	for _, key := range denied {
		if err := extension.ValidateEnvOverrides(map[string]string{key: "evil"}, nil); err == nil {
			t.Fatalf("ValidateEnvOverrides(%q) succeeded, want forbidden error", key)
		}
		// Mandatory denylist must win even if allowlist is "*".
		if err := extension.ValidateEnvOverrides(map[string]string{key: "evil"}, []string{"*"}); err == nil {
			t.Fatalf("ValidateEnvOverrides(%q, [*]) succeeded, want forbidden error", key)
		}
	}

	if err := extension.ValidateEnvOverrides(map[string]string{
		"DISPLAY":    "127.0.0.1:10.0",
		"XAUTHORITY": "/tmp/kube-ssh-x11-123/Xauthority",
	}, nil); err != nil {
		t.Fatalf("ValidateEnvOverrides(valid) error = %v", err)
	}

	if err := extension.ValidateEnvOverrides(map[string]string{"DISPLAY": "127.0.0.1:10.0"}, []string{"DISPLAY", "XAUTHORITY"}); err != nil {
		t.Fatalf("ValidateEnvOverrides(allowlisted) error = %v", err)
	}
	if err := extension.ValidateEnvOverrides(map[string]string{"OTHER": "1"}, []string{"DISPLAY", "XAUTHORITY"}); err == nil {
		t.Fatal("ValidateEnvOverrides(non-allowlisted) succeeded, want error")
	}

	for name, overrides := range map[string]map[string]string{
		"empty key":  {"": "1"},
		"equals key": {"A=B": "1"},
		"nul value":  {"DISPLAY": "127.0.0.1\x00:10"},
		"oversize":   {"DISPLAY": strings.Repeat("a", 5000)},
	} {
		if err := extension.ValidateEnvOverrides(overrides, nil); err == nil {
			t.Fatalf("ValidateEnvOverrides(%s) succeeded, want error", name)
		}
	}
}

func TestIsReservedChannel(t *testing.T) {
	for _, reserved := range []string{
		sshprotocol.ChannelSession,
		sshprotocol.ChannelDirectTCPIP,
		sshprotocol.ChannelForwardedTCPIP,
		sshprotocol.ChannelAgent,
	} {
		if !extension.IsReservedChannel(reserved) {
			t.Fatalf("IsReservedChannel(%q) = false, want true", reserved)
		}
	}
	for _, allowed := range []string{"x11", "custom@example.com"} {
		if extension.IsReservedChannel(allowed) {
			t.Fatalf("IsReservedChannel(%q) = true, want false", allowed)
		}
	}
}
