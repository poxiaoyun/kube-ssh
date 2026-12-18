package gateway

import (
	"context"
	"fmt"
	"strings"
	"time"

	sshv1 "xiaoshiai.cn/kube-ssh/apis/ssh/v1"
	"xiaoshiai.cn/kube-ssh/pkg/target"
	"xiaoshiai.cn/kube-ssh/pkg/wildcard"
)

type effectiveSessionPolicy struct {
	DefaultShell string

	globalEnvAllowlist  []string
	accessEnvAllowlist  []string
	accessEnvConfigured bool

	IdleTimeout time.Duration
	MaxDuration time.Duration
}

func buildGlobalSessionPolicy(opts *Options) effectiveSessionPolicy {
	return effectiveSessionPolicy{
		DefaultShell:        opts.Policy.Defaults.DefaultShell,
		globalEnvAllowlist:  append([]string(nil), opts.Policy.Limits.EnvAllowlist...),
		accessEnvAllowlist:  append([]string(nil), opts.Policy.Defaults.EnvAllowlist...),
		accessEnvConfigured: true,
		IdleTimeout:         boundedDuration(opts.Policy.Defaults.IdleTimeout, opts.Policy.Limits.IdleTimeout),
		MaxDuration:         boundedDuration(opts.Policy.Defaults.MaxDuration, opts.Policy.Limits.MaxDuration),
	}
}

func buildAccessSessionPolicy(opts *Options, access *sshv1.Access) effectiveSessionPolicy {
	if access == nil {
		return buildGlobalSessionPolicy(opts)
	}
	return buildSessionPolicy(opts, access.Spec.Session)
}

func buildSessionPolicy(opts *Options, session *sshv1.SessionPolicy) effectiveSessionPolicy {
	policy := buildGlobalSessionPolicy(opts)
	if session == nil {
		return policy
	}
	if session.DefaultShell != "" {
		policy.DefaultShell = session.DefaultShell
	}
	if session.EnvAllowlist != nil {
		policy.accessEnvConfigured = true
		policy.accessEnvAllowlist = append([]string(nil), session.EnvAllowlist...)
	}
	if session.IdleTimeout != nil {
		if duration := positiveDuration(session.IdleTimeout.Duration); duration > 0 {
			policy.IdleTimeout = boundedDuration(duration, opts.Policy.Limits.IdleTimeout)
		}
	}
	if session.MaxDuration != nil {
		if duration := positiveDuration(session.MaxDuration.Duration); duration > 0 {
			policy.MaxDuration = boundedDuration(duration, opts.Policy.Limits.MaxDuration)
		}
	}
	return policy
}

func boundedDuration(value, limit time.Duration) time.Duration {
	value = positiveDuration(value)
	limit = positiveDuration(limit)
	switch {
	case value == 0:
		return limit
	case limit == 0:
		return value
	default:
		return min(value, limit)
	}
}

func (p effectiveSessionPolicy) envAllowed(key string) bool {
	if !envAllowlistAllows(p.globalEnvAllowlist, key) {
		return false
	}
	if p.accessEnvConfigured && !envAllowlistAllows(p.accessEnvAllowlist, key) {
		return false
	}
	return true
}

func envAllowlistAllows(allowlist []string, key string) bool {
	if len(allowlist) == 0 {
		return false
	}
	upper := strings.ToUpper(key)
	for _, pattern := range allowlist {
		p := strings.ToUpper(pattern)
		if p == "*" {
			return true
		}
		if strings.HasSuffix(p, "*") {
			if strings.HasPrefix(upper, p[:len(p)-1]) {
				return true
			}
			continue
		}
		if upper == p {
			return true
		}
	}
	return false
}

func positiveDuration(duration time.Duration) time.Duration {
	return max(duration, 0)
}

func (s *gateway) resolveSessionPolicy(ctx context.Context, targetAccess *target.Access, nodeAccessName string) (effectiveSessionPolicy, error) {
	opts := s.opts
	var policy effectiveSessionPolicy
	switch {
	case nodeAccessName != "":
		if s.nodeAccessPolicy == nil {
			return effectiveSessionPolicy{}, fmt.Errorf("node access policy is not configured")
		}
		na, err := s.nodeAccessPolicy.Get(ctx, nodeAccessName)
		if err != nil {
			return effectiveSessionPolicy{}, err
		}
		policy = buildSessionPolicy(opts, na.Spec.Session)
	case targetAccess == nil:
		policy = buildGlobalSessionPolicy(opts)
	default:
		access, err := s.sessionPolicyAccess(ctx, targetAccess)
		if err != nil {
			return effectiveSessionPolicy{}, err
		}
		policy = buildAccessSessionPolicy(opts, access)
	}
	if !stringAllowed(opts.Policy.Limits.Shells, policy.DefaultShell) {
		return effectiveSessionPolicy{}, fmt.Errorf("shell %q exceeds global policy limits", policy.DefaultShell)
	}
	return policy, nil
}

func stringAllowed(patterns []string, value string) bool {
	return wildcard.MatchAny(patterns, value)
}

func (s *gateway) sessionPolicyAccess(ctx context.Context, targetAccess *target.Access) (*sshv1.Access, error) {
	if targetAccess.Namespace == "" || targetAccess.Name == "" {
		return nil, fmt.Errorf("incomplete access identity")
	}
	return s.accessPolicy.Get(ctx, targetAccess.Namespace, targetAccess.Name)
}
