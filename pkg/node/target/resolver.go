package nodetarget

import (
	"context"
	"fmt"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"xiaoshiai.cn/kube-ssh/pkg/target"
)

// NodeLister reads Kubernetes Node objects by name from an informer cache.
type NodeLister interface {
	// Get returns the named Node object or a NotFound error.
	Get(name string) (*corev1.Node, error)
}

// Resolver resolves direct node+<nodeName> SSH locators to bound Node targets.
type Resolver struct {
	lister NodeLister
}

// NewResolver constructs a direct Node target resolver backed by lister.
func NewResolver(lister NodeLister) *Resolver {
	return &Resolver{lister: lister}
}

// Resolve maps a direct node+<nodeName> SSHUser to one bound Node target.
func (r *Resolver) Resolve(_ context.Context, input target.ResolveInput) (*target.Target, error) {
	loc, ok, err := ParseLocator(input.SSHUser)
	if err != nil {
		return nil, err
	}
	if !ok {
		return nil, apierrors.NewBadRequest(fmt.Sprintf("ssh username %q is not a node locator", input.SSHUser))
	}
	if loc.AccessName != "" {
		return nil, apierrors.NewBadRequest(fmt.Sprintf("ssh username %q requires a NodeAccess resolver", input.SSHUser))
	}
	node, err := r.lister.Get(loc.NodeName)
	if err != nil {
		return nil, fmt.Errorf("get node %q: %w", loc.NodeName, err)
	}
	return Bind(node)
}
