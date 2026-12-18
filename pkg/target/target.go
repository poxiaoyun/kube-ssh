// Package target resolves authenticated SSH connections to destinations.
package target

import (
	"context"
	"strings"
)

const (
	// KindPod identifies a Kubernetes Pod/container destination.
	KindPod = "kube"
	// KindNode identifies a Kubernetes Node host destination.
	KindNode = "node"
	// KindExternalSSH identifies an upstream SSH server destination.
	KindExternalSSH = "ssh"
)

// Target identifies a connection destination selected by a resolver.
//
// A target is the destination of the SSH connection, such as a Kubernetes
// workload instance. It is intentionally separate from the authenticated
// caller identity.
type Target struct {
	Kind    string
	Options []Option

	// Access is the Access resource that produced this target.
	Access *Access
	// Pod is the bound Pod instance for KindPod.
	Pod *PodBinding
	// Node is the bound Node instance for KindNode.
	Node *NodeBinding
	// External is the bound external SSH endpoint for KindExternalSSH.
	External *ExternalBinding
}

// Access identifies the Access resource that owns a target.
type Access struct {
	Namespace string
	Name      string
}

// PodBinding identifies one Pod instance captured by a resolver.
type PodBinding struct {
	Namespace string
	Pod       string
	Container string
	UID       string
	NodeName  string
	HostIP    string
}

// NodeBinding identifies one Kubernetes Node instance captured by a resolver.
type NodeBinding struct {
	// Name is the Kubernetes Node object name.
	Name string
	// UID is the Kubernetes Node object UID bound at target resolution.
	UID string
	// InternalIP is the Node InternalIP address bound at target resolution.
	InternalIP string
	// NodeAccess is the cluster-scoped NodeAccess policy name when selected via
	// node+<nodeAccess>~<nodeName>, empty for direct node+<nodeName>.
	NodeAccess string
}

// ExternalBinding identifies one external Access endpoint captured by access
// policy.
type ExternalBinding struct {
	Endpoint   string
	AccessUID  string
	Generation int64
}

// NewNode builds a Node host target bound to one Kubernetes Node instance.
func NewNode(name, uid, internalIP string) *Target {
	return NewNodeWithAccess(name, uid, internalIP, "")
}

// NewNodeWithAccess builds a Node host target bound to one Kubernetes Node
// instance and an optional cluster-scoped NodeAccess policy name.
func NewNodeWithAccess(name, uid, internalIP, nodeAccess string) *Target {
	options := make([]Option, 0, 2)
	if nodeAccess != "" {
		options = append(options, Option{Key: "nodeaccesses", Value: nodeAccess})
	}
	options = append(options, Option{Key: "nodes", Value: name})
	return &Target{
		Kind:    KindNode,
		Options: options,
		Node: &NodeBinding{
			Name:       name,
			UID:        uid,
			InternalIP: internalIP,
			NodeAccess: nodeAccess,
		},
	}
}

// NewExternal builds an external SSH target bound to one Access endpoint.
func NewExternal(namespace, access, endpoint, accessUID string, generation int64) *Target {
	return &Target{
		Kind:   KindExternalSSH,
		Access: &Access{Namespace: namespace, Name: access},
		Options: []Option{
			{Key: "namespaces", Value: namespace},
			{Key: "accesses", Value: access},
			{Key: "endpoints", Value: endpoint},
		},
		External: &ExternalBinding{
			Endpoint:   endpoint,
			AccessUID:  accessUID,
			Generation: generation,
		},
	}
}

// Option is one ordered component of a target locator.
type Option struct {
	Key   string
	Value string
}

// ResolveInput describes the authenticated SSH connection being mapped to a
// connection target.
//
// SSHUser is the raw SSH login name. kube-ssh treats it as the Access locator
// because SSH has no better client-compatible field for target selection. The
// gateway locates the Access before authentication and passes the authenticated
// identity here for resolver-owned selection such as session affinity.
type ResolveInput struct {
	// SSHUser is the raw SSH login name. kube-ssh uses it only as a target
	// locator; it is never an identity source.
	SSHUser string
	// UserName is the stable authenticated caller name.
	UserName string
	// SourceIP is the peer IP address observed by the kube-ssh gateway. In
	// Kubernetes deployments this may be a node, load balancer, proxy, or NAT
	// address rather than the real SSH client IP, so resolvers should treat it as
	// a best-effort affinity hint instead of a stable caller identity.
	SourceIP string
}

// Resolver maps an authenticated SSH connection to exactly one Target.
//
// Resolver implementations map the located Access to one bound target. They
// should not decide whether the caller is allowed to perform a capability on
// the resolved target; that is the authorizer's responsibility.
type Resolver interface {
	// Resolve maps input to exactly one connection target.
	Resolve(ctx context.Context, input ResolveInput) (*Target, error)
}

// Option returns the value of the first locator option with the given key.
func (t Target) Option(key string) string {
	for _, option := range t.Options {
		if option.Key == key {
			return option.Value
		}
	}
	return ""
}

// String returns the canonical target locator path.
func (t Target) String() string {
	var path strings.Builder
	path.WriteString(t.Kind)
	for _, option := range t.Options {
		path.WriteString("/")
		path.WriteString(option.Key)
		path.WriteString("/")
		path.WriteString(option.Value)
	}
	return path.String()
}
