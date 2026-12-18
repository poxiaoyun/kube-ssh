package nodeaccess

import (
	"context"
	"fmt"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	sshv1 "xiaoshiai.cn/kube-ssh/apis/ssh/v1"
	"xiaoshiai.cn/kube-ssh/pkg/node/target"
	"xiaoshiai.cn/kube-ssh/pkg/target"
)

// Resolver resolves node+<nodeAccess>~<nodeName> locators against a
// cluster-scoped NodeAccess policy and live Node lister.
type Resolver struct {
	store Getter
	nodes nodetarget.NodeLister
}

// NewResolver constructs a NodeAccess target resolver.
func NewResolver(store Getter, nodes nodetarget.NodeLister) *Resolver {
	return &Resolver{store: store, nodes: nodes}
}

// Resolve verifies that the named NodeAccess exists and permits the named Node,
// then binds the live Node snapshot.
func (r *Resolver) Resolve(ctx context.Context, input target.ResolveInput) (*target.Target, error) {
	loc, ok, err := nodetarget.ParseLocator(input.SSHUser)
	if err != nil {
		return nil, err
	}
	if !ok || loc.AccessName == "" {
		return nil, apierrors.NewBadRequest(fmt.Sprintf("ssh username %q is not a node access locator", input.SSHUser))
	}
	na, err := r.store.Get(ctx, loc.AccessName)
	if err != nil {
		return nil, err
	}
	node, err := r.nodes.Get(loc.NodeName)
	if err != nil {
		return nil, fmt.Errorf("get node %q: %w", loc.NodeName, err)
	}
	if !MatchNode(na, node) {
		return nil, apierrors.NewForbidden(
			sshv1.Resource("nodeaccesses"),
			na.Name,
			fmt.Errorf("node %q is not permitted by node access %q", loc.NodeName, na.Name),
		)
	}
	return nodetarget.BindWithAccess(node, na.Name)
}
