package extension

import (
	"fmt"
	"strings"

	"xiaoshiai.cn/kube-ssh/pkg/sshprotocol"
	"xiaoshiai.cn/kube-ssh/pkg/wildcard"
)

const maxEnvOverrideValueBytes = 4096

// ValidateEnvOverrides enforces mandatory denylist, optional allowlist, and
// key/value syntax rules for environment overrides returned by an extension.
// allowSSHAuthSock permits SSH_AUTH_SOCK for the authorized agent-forwarding
// operation only.
func ValidateEnvOverrides(overrides map[string]string, allowlist []string, allowSSHAuthSock bool) error {
	for key, value := range overrides {
		if err := validateEnvKey(key); err != nil {
			return err
		}
		if err := validateEnvValue(key, value); err != nil {
			return err
		}
		if isDeniedEnvKey(key) && (!allowSSHAuthSock || !strings.EqualFold(key, sshprotocol.EnvironmentSSHAuthSock)) {
			return fmt.Errorf("extension environment override %q is forbidden", key)
		}
		if len(allowlist) > 0 && !envAllowlistMatches(allowlist, key) {
			return fmt.Errorf("extension environment override %q is not in allowlist", key)
		}
	}
	return nil
}

// IsReservedChannel reports whether channelType is a built-in SSH channel type
// that extensions are forbidden from opening via ext.open_channel.
func IsReservedChannel(channelType string) bool {
	switch channelType {
	case sshprotocol.ChannelSession,
		sshprotocol.ChannelDirectTCPIP,
		sshprotocol.ChannelForwardedTCPIP,
		sshprotocol.ChannelAgent,
		sshprotocol.ChannelX11:
		return true
	default:
		return false
	}
}

func validateEnvKey(key string) error {
	if key == "" {
		return fmt.Errorf("extension environment override key is empty")
	}
	for i := 0; i < len(key); i++ {
		b := key[i]
		if b == '=' || b == 0 || b < 0x20 || b > 0x7e {
			return fmt.Errorf("extension environment override key %q contains invalid byte", key)
		}
	}
	return nil
}

func validateEnvValue(key, value string) error {
	if len(value) > maxEnvOverrideValueBytes {
		return fmt.Errorf("extension environment override %q exceeds maximum length", key)
	}
	if strings.IndexByte(value, 0) >= 0 {
		return fmt.Errorf("extension environment override %q contains NUL byte", key)
	}
	return nil
}

func isDeniedEnvKey(key string) bool {
	upper := strings.ToUpper(key)
	switch upper {
	case "LD_PRELOAD", "LD_LIBRARY_PATH", "LD_AUDIT",
		"PATH", "HOME", "SHELL", "USER", "IFS",
		sshprotocol.EnvironmentSSHAuthSock:
		return true
	}
	return strings.HasPrefix(upper, "KUBERNETES_")
}

func envAllowlistMatches(allowlist []string, key string) bool {
	upperKey := strings.ToUpper(key)
	upperPatterns := make([]string, len(allowlist))
	for i, pattern := range allowlist {
		upperPatterns[i] = strings.ToUpper(pattern)
	}
	return wildcard.MatchAny(upperPatterns, upperKey)
}
