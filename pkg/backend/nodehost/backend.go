// Package nodehost implements the gateway-side Node host backend and the
// node-side host execution server for Node SSH.
package nodehost

import (
	"context"
	"fmt"
	"strconv"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"
	"xiaoshiai.cn/kube-ssh/pkg/backend"
	"xiaoshiai.cn/kube-ssh/pkg/ioproxy"
	"xiaoshiai.cn/kube-ssh/pkg/node/client"
	"xiaoshiai.cn/kube-ssh/pkg/node/target"
	"xiaoshiai.cn/kube-ssh/pkg/target"
)

// Backend executes SSH operations against bound Kubernetes Nodes through
// kube-ssh-node's authenticated host routes.
type Backend struct {
	client     kubernetes.Interface
	nodeClient *nodeclient.Client
}

// NewBackend creates a Node host backend backed by client and a shared
// nodeclient.Client.
func NewBackend(client kubernetes.Interface, nodeClient *nodeclient.Client) *Backend {
	return &Backend{client: client, nodeClient: nodeClient}
}

func (b *Backend) locate(ctx context.Context, tgt *target.Target) (target.NodeBinding, error) {
	binding, err := nodetarget.Parse(tgt)
	if err != nil {
		return target.NodeBinding{}, err
	}
	node, err := b.client.CoreV1().Nodes().Get(ctx, binding.Name, metav1.GetOptions{})
	if err != nil {
		return target.NodeBinding{}, fmt.Errorf("resolve target Node for host backend: %w", err)
	}
	if node.DeletionTimestamp != nil || !nodetarget.IsReady(node) {
		return target.NodeBinding{}, apierrors.NewServiceUnavailable(fmt.Sprintf("node %q is not ready", node.Name))
	}
	if binding.UID != string(node.UID) {
		return target.NodeBinding{}, apierrors.NewConflict(corev1.Resource("nodes"), node.Name, fmt.Errorf("node %q was replaced after target resolution", node.Name))
	}
	currentIP := nodetarget.InternalIP(node)
	if currentIP == "" {
		return target.NodeBinding{}, apierrors.NewServiceUnavailable(fmt.Sprintf("node %q has no InternalIP", node.Name))
	}
	if binding.InternalIP != currentIP {
		return target.NodeBinding{}, apierrors.NewConflict(corev1.Resource("nodes"), node.Name, fmt.Errorf("node %q address changed after target resolution", node.Name))
	}
	return binding, nil
}

// Exec runs a command or shell in the target Node's host namespaces.
func (b *Backend) Exec(ctx context.Context, req backend.ExecRequest) (int, error) {
	binding, err := b.locate(ctx, req.Target)
	if err != nil {
		return 1, err
	}
	u := b.nodeClient.Endpoint(binding.InternalIP, "node", binding.Name, "exec")
	query := u.Query()
	for _, value := range req.Command {
		query.Add(nodeclient.QueryCommand, value)
	}
	query.Set(nodeclient.QueryStdin, strconv.FormatBool(req.Stdin != nil))
	query.Set(nodeclient.QueryStdout, strconv.FormatBool(req.Stdout != nil))
	query.Set(nodeclient.QueryStderr, strconv.FormatBool(!req.TTY && req.Stderr != nil))
	query.Set(nodeclient.QueryTTY, strconv.FormatBool(req.TTY))
	u.RawQuery = query.Encode()
	return b.nodeClient.StreamExec(ctx, u, nodeclient.ExecStreamOptions{
		Stdin:             req.Stdin,
		Stdout:            req.Stdout,
		Stderr:            req.Stderr,
		TTY:               req.TTY,
		TerminalSizeQueue: req.TerminalSizeQueue,
	})
}

// ExecHelper runs a staged helper command in the target Node's host namespaces.
func (b *Backend) ExecHelper(ctx context.Context, req backend.HelperExecRequest) (int, error) {
	binding, err := b.locate(ctx, req.Target)
	if err != nil {
		return 1, err
	}
	u := b.nodeClient.Endpoint(binding.InternalIP, "node", binding.Name, "helper", req.Capability)
	query := u.Query()
	for _, value := range req.Command {
		query.Add(nodeclient.QueryArgument, value)
	}
	query.Set(nodeclient.QueryStdin, strconv.FormatBool(req.Stdin != nil))
	query.Set(nodeclient.QueryStdout, strconv.FormatBool(req.Stdout != nil))
	query.Set(nodeclient.QueryStderr, strconv.FormatBool(req.Stderr != nil))
	u.RawQuery = query.Encode()
	return b.nodeClient.StreamExec(ctx, u, nodeclient.ExecStreamOptions{
		Stdin:  req.Stdin,
		Stdout: req.Stdout,
		Stderr: req.Stderr,
	})
}

// PortForward opens a host-local loopback port-forward on the target Node.
func (b *Backend) PortForward(ctx context.Context, req backend.PortForwardRequest) (ioproxy.HalfCloser, error) {
	binding, err := b.locate(ctx, req.Target)
	if err != nil {
		return nil, err
	}
	u := b.nodeClient.Endpoint(binding.InternalIP, "node", binding.Name, "portforward")
	query := u.Query()
	query.Set(nodeclient.QueryPort, strconv.FormatUint(uint64(req.Port), 10))
	u.RawQuery = query.Encode()
	return b.nodeClient.PortForward(ctx, u, req.Port)
}
