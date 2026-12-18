// Package nodetarget owns Kubernetes Node target locator parsing, binding, and
// resolution.
package nodetarget

import (
	"fmt"
	"strings"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"xiaoshiai.cn/kube-ssh/pkg/target"
)

const (
	// OptionNodes is the Kubernetes Node target option key.
	OptionNodes = "nodes"
	// LocatorPrefix identifies a Node SSH username locator ("node+...").
	LocatorPrefix = "node+"
)

// Locator is a parsed Node SSH username locator.
//
// When AccessName is empty ("node+<nodeName>"), the connection targets the
// named Node directly using gateway-level identity and RBAC/webhook
// authorization. When AccessName is non-empty ("node+<nodeAccess>~<nodeName>"),
// the connection is governed by the named cluster-scoped NodeAccess policy.
type Locator struct {
	// AccessName is the cluster-scoped NodeAccess policy name, empty for direct
	// node+<nodeName> connections.
	AccessName string
	// NodeName is the exact Kubernetes Node object name.
	NodeName string
}

// ParseLocator parses an SSH username as a Node target locator.
//
// It returns ok=true only when sshUser starts with LocatorPrefix ("node+").
// Invalid forms ("node+", "node+~worker-1", "node+ops~", "node+a~b~c") return
// ok=true and a non-nil error. All other usernames return ok=false, err=nil so
// the namespaced Access locator grammar handles them.
func ParseLocator(sshUser string) (Locator, bool, error) {
	if !strings.HasPrefix(sshUser, LocatorPrefix) {
		return Locator{}, false, nil
	}
	body := strings.TrimPrefix(sshUser, LocatorPrefix)
	if body == "" {
		return Locator{}, true, apierrors.NewBadRequest("node locator requires a node name")
	}
	accessName, nodeName, hasTilde := strings.Cut(body, "~")
	if !hasTilde {
		return Locator{NodeName: body}, true, nil
	}
	if accessName == "" || nodeName == "" || strings.Contains(nodeName, "~") {
		return Locator{}, true, apierrors.NewBadRequest("node access locator must be node+<nodeAccess>~<nodeName>")
	}
	return Locator{AccessName: accessName, NodeName: nodeName}, true, nil
}

// IsReady reports whether node currently has condition NodeReady=True.
func IsReady(node *corev1.Node) bool {
	if node == nil {
		return false
	}
	for _, condition := range node.Status.Conditions {
		if condition.Type == corev1.NodeReady {
			return condition.Status == corev1.ConditionTrue
		}
	}
	return false
}

// InternalIP returns the first NodeInternalIP address reported by node, or "".
func InternalIP(node *corev1.Node) string {
	if node == nil {
		return ""
	}
	for _, addr := range node.Status.Addresses {
		if addr.Type == corev1.NodeInternalIP && addr.Address != "" {
			return addr.Address
		}
	}
	return ""
}

// Bind constructs an immutable Node target from one live Kubernetes Node
// snapshot, verifying that the Node is Ready, has a UID, and reports an
// InternalIP.
func Bind(node *corev1.Node) (*target.Target, error) {
	return BindWithAccess(node, "")
}

// BindWithAccess constructs an immutable Node target bound to one live Node
// snapshot and an optional cluster-scoped NodeAccess policy name.
func BindWithAccess(node *corev1.Node, nodeAccess string) (*target.Target, error) {
	if node == nil || node.Name == "" || node.UID == "" {
		return nil, apierrors.NewServiceUnavailable("node identity is incomplete")
	}
	if node.DeletionTimestamp != nil || !IsReady(node) {
		return nil, apierrors.NewServiceUnavailable(fmt.Sprintf("node %q is not ready", node.Name))
	}
	ip := InternalIP(node)
	if ip == "" {
		return nil, apierrors.NewServiceUnavailable(fmt.Sprintf("node %q has no InternalIP", node.Name))
	}
	return target.NewNodeWithAccess(node.Name, string(node.UID), ip, nodeAccess), nil
}

// Parse extracts the bound Node identity from tgt.
func Parse(tgt *target.Target) (target.NodeBinding, error) {
	if tgt == nil {
		return target.NodeBinding{}, apierrors.NewBadRequest("target is not specified")
	}
	if tgt.Kind != target.KindNode {
		return target.NodeBinding{}, apierrors.NewBadRequest(fmt.Sprintf("unsupported target kind %q", tgt.Kind))
	}
	if tgt.Node == nil || tgt.Node.Name == "" || tgt.Node.UID == "" || tgt.Node.InternalIP == "" {
		return target.NodeBinding{}, apierrors.NewBadRequest("node target is not bound to a node instance")
	}
	return *tgt.Node, nil
}
