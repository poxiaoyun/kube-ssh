package accesspolicy

import (
	"context"
	"fmt"
	"net"
	"slices"

	sshv1 "xiaoshiai.cn/kube-ssh/apis/ssh/v1"
	"xiaoshiai.cn/kube-ssh/pkg/authz"
	"xiaoshiai.cn/kube-ssh/pkg/target"
	"xiaoshiai.cn/kube-ssh/pkg/wildcard"
)

type Authorizer struct {
	store    AccessGetter
	defaults CapabilityDefaults
}

// CapabilityDefaults supplies fallback capability rules when an Access or
// NodeAccess credential omits them.
type CapabilityDefaults struct {
	// Allow lists the default allowed capabilities when a credential omits Allow.
	Allow []sshv1.Capability
	// LocalForwardDestinations lists default host:port patterns for local forwarding.
	LocalForwardDestinations []string
	// RemoteForwardBinds lists default host:port patterns for remote forwarding.
	RemoteForwardBinds []string
}

// AuthorizerOptions configures Access operation authorization.
type AuthorizerOptions struct {
	Defaults CapabilityDefaults
}

func NewAuthorizer(store AccessGetter, options AuthorizerOptions) *Authorizer {
	return &Authorizer{store: store, defaults: options.Defaults}
}

func (a *Authorizer) Authorize(ctx context.Context, req authz.Request) (authz.Decision, string, error) {
	if resourceName(req.Attributes.Resources, "targets") == target.KindNode {
		return authz.DecisionNoOpinion, "", nil
	}
	if req.Access == nil || req.Access.Namespace == "" || req.Access.Name == "" {
		return authz.DecisionDeny, "target access is required", nil
	}
	if a == nil || a.store == nil {
		return authz.DecisionNoOpinion, "", fmt.Errorf("access authorizer requires a store")
	}
	access, err := a.store.Get(ctx, req.Access.Namespace, req.Access.Name)
	if err != nil {
		return authz.DecisionDeny, "target access no longer exists", nil
	}
	container := resourceName(req.Attributes.Resources, "containers")
	if container != "" && !containerAllowed(access.Spec.Containers, container) {
		return authz.DecisionDeny, "container not allowed", nil
	}
	if req.AccessCredential == "" {
		// Non-Access identities are constrained by the gateway policy guard;
		// leave the terminal decision to later authorizers.
		return authz.DecisionNoOpinion, "", nil
	}
	credential := findCredential(access, req.AccessCredential)
	if credential == nil {
		return authz.DecisionDeny, "authenticated credential no longer exists", nil
	}
	if container != "" && !containerAllowed(credential.Containers, container) {
		return authz.DecisionDeny, "container not allowed", nil
	}
	if allowed, reason := EvaluateCapability(credential.Capabilities, a.defaults, req.Attributes); !allowed {
		return authz.DecisionDeny, reason, nil
	}
	return authz.DecisionAllow, "", nil
}

func findCredential(access *sshv1.Access, username string) *sshv1.AccessCredential {
	for i := range access.Spec.Credentials {
		if access.Spec.Credentials[i].Username == username {
			return &access.Spec.Credentials[i]
		}
	}
	return nil
}

// EvaluateCapability checks whether attrs satisfies policy, falling back to
// defaults when policy omits a field.
func EvaluateCapability(policy sshv1.CapabilityPolicy, defaults CapabilityDefaults, attrs authz.Attributes) (bool, string) {
	capability := sshv1.Capability(attrs.Action)
	allowedCapabilities := policy.Allow
	if len(allowedCapabilities) == 0 {
		allowedCapabilities = defaults.Allow
	}
	if len(allowedCapabilities) > 0 && !slices.Contains(allowedCapabilities, capability) && !slices.Contains(allowedCapabilities, "*") {
		return false, "capability not allowed"
	}
	switch capability {
	case sshv1.CapabilityLocalForward:
		allow := defaults.LocalForwardDestinations
		if policy.LocalForward != nil && len(policy.LocalForward.AllowDestinations) > 0 {
			allow = policy.LocalForward.AllowDestinations
		}
		if len(allow) > 0 {
			destination := net.JoinHostPort(GetExtra(attrs.Extra, "destination_host"), GetExtra(attrs.Extra, "destination_port"))
			if !wildcard.MatchAny(allow, destination) {
				return false, "local forward destination not allowed"
			}
		}
	case sshv1.CapabilityRemoteForward:
		allow := defaults.RemoteForwardBinds
		if policy.RemoteForward != nil && len(policy.RemoteForward.AllowBinds) > 0 {
			allow = policy.RemoteForward.AllowBinds
		}
		if len(allow) > 0 {
			bind := net.JoinHostPort(GetExtra(attrs.Extra, "bind_host"), GetExtra(attrs.Extra, "bind_port"))
			if !wildcard.MatchAny(allow, bind) {
				return false, "remote forward bind not allowed"
			}
		}
	}
	return true, ""
}

func resourceName(resources []authz.AttributeResource, resource string) string {
	for _, item := range resources {
		if item.Resource == resource {
			return item.Name
		}
	}
	return ""
}
