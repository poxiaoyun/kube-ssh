package nodeaccess

import (
	"context"

	sshv1 "xiaoshiai.cn/kube-ssh/apis/ssh/v1"
	"xiaoshiai.cn/kube-ssh/pkg/accesspolicy"
	"xiaoshiai.cn/kube-ssh/pkg/authz"
	"xiaoshiai.cn/kube-ssh/pkg/node/target"
)

// Authorizer enforces cluster-scoped NodeAccess node allowlists and credential
// capability policies.
type Authorizer struct {
	store    Getter
	nodes    nodetarget.NodeLister
	defaults accesspolicy.CapabilityDefaults
}

// NewAuthorizer constructs a NodeAccess authorizer.
func NewAuthorizer(store Getter, nodes nodetarget.NodeLister, defaults accesspolicy.CapabilityDefaults) *Authorizer {
	return &Authorizer{store: store, nodes: nodes, defaults: defaults}
}

// Authorize evaluates a NodeAccess-scoped operation. Requests without a
// NodeAccess return DecisionNoOpinion so direct Node SSH and Access targets
// continue through the rest of the authorizer chain.
func (a *Authorizer) Authorize(ctx context.Context, req authz.Request) (authz.Decision, string, error) {
	if req.NodeAccess == "" {
		return authz.DecisionNoOpinion, "", nil
	}
	na, err := a.store.Get(ctx, req.NodeAccess)
	if err != nil {
		return authz.DecisionDeny, "target node access no longer exists", nil
	}
	nodeName := resourceName(req.Attributes.Resources, nodetarget.OptionNodes)
	if nodeName == "" {
		return authz.DecisionDeny, "target node is required", nil
	}
	node, err := a.nodes.Get(nodeName)
	if err != nil || !MatchNode(na, node) {
		return authz.DecisionDeny, "node is not permitted by node access", nil
	}
	if req.AccessCredential == "" {
		return authz.DecisionNoOpinion, "", nil
	}
	cred := findCredential(na, req.AccessCredential)
	if cred == nil {
		return authz.DecisionDeny, "authenticated credential no longer exists", nil
	}
	if allowed, reason := accesspolicy.EvaluateCapability(cred.Capabilities, a.defaults, req.Attributes); !allowed {
		return authz.DecisionDeny, reason, nil
	}
	return authz.DecisionAllow, "", nil
}

func findCredential(na *sshv1.NodeAccess, username string) *sshv1.NodeAccessCredential {
	for i := range na.Spec.Credentials {
		if na.Spec.Credentials[i].Username == username {
			return &na.Spec.Credentials[i]
		}
	}
	return nil
}

func resourceName(resources []authz.AttributeResource, resource string) string {
	for _, item := range resources {
		if item.Resource == resource {
			return item.Name
		}
	}
	return ""
}
