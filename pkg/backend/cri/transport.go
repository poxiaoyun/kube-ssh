// Package cri implements Pod backend transport through the node-local CRI data plane.
package cri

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
	"xiaoshiai.cn/kube-ssh/pkg/podtarget"
	"xiaoshiai.cn/kube-ssh/pkg/target"
)

// Transport executes Pod backend primitives through the node-local CRI data plane.
type Transport struct {
	client     kubernetes.Interface
	nodeClient *nodeclient.Client
}

type podLocation struct {
	Namespace string
	Pod       string
	UID       string
	Container string
	HostIP    string
	NodeName  string
}

// New creates a gateway-to-node CRI transport using a new nodeclient.Client.
func New(client kubernetes.Interface, options nodeclient.Options) (*Transport, error) {
	nc, err := nodeclient.New(options)
	if err != nil {
		return nil, err
	}
	return NewWithClient(client, nc), nil
}

// NewWithClient creates a gateway-to-node CRI transport backed by an existing
// shared nodeclient.Client.
func NewWithClient(client kubernetes.Interface, nodeClient *nodeclient.Client) *Transport {
	return &Transport{client: client, nodeClient: nodeClient}
}

func (t *Transport) locate(ctx context.Context, tgt *target.Target) (podLocation, error) {
	podTarget, err := podtarget.Parse(tgt)
	if err != nil {
		return podLocation{}, err
	}
	pod, err := t.client.CoreV1().Pods(podTarget.Namespace).Get(ctx, podTarget.Pod, metav1.GetOptions{})
	if err != nil {
		return podLocation{}, fmt.Errorf("resolve target Pod for CRI transport: %w", err)
	}
	if pod.UID == "" || pod.Spec.NodeName == "" || pod.Status.HostIP == "" {
		return podLocation{}, apierrors.NewServiceUnavailable(fmt.Sprintf("pod %s/%s is not assigned to a reachable node", pod.Namespace, pod.Name))
	}
	if pod.Status.Phase != corev1.PodRunning || pod.DeletionTimestamp != nil {
		return podLocation{}, apierrors.NewServiceUnavailable(fmt.Sprintf("pod %s/%s is not running", pod.Namespace, pod.Name))
	}
	binding := podtarget.BoundIdentity(tgt)
	if binding.UID == "" || binding.NodeName == "" || binding.HostIP == "" {
		return podLocation{}, apierrors.NewBadRequest(fmt.Sprintf("pod %s/%s target is not bound to a node instance", pod.Namespace, pod.Name))
	}
	if binding.UID != string(pod.UID) {
		return podLocation{}, apierrors.NewConflict(corev1.Resource("pods"), pod.Name, fmt.Errorf("pod %s/%s was replaced after target resolution", pod.Namespace, pod.Name))
	}
	if binding.NodeName != pod.Spec.NodeName || binding.HostIP != pod.Status.HostIP {
		return podLocation{}, apierrors.NewConflict(corev1.Resource("pods"), pod.Name, fmt.Errorf("pod %s/%s moved after target resolution", pod.Namespace, pod.Name))
	}
	return podLocation{
		Namespace: pod.Namespace, Pod: pod.Name, UID: string(pod.UID), Container: podTarget.Container,
		HostIP: pod.Status.HostIP, NodeName: pod.Spec.NodeName,
	}, nil
}

// Exec runs a command through the target node's CRI streaming server.
func (t *Transport) Exec(ctx context.Context, req backend.ExecRequest) (int, error) {
	location, err := t.locate(ctx, req.Target)
	if err != nil {
		return 1, err
	}
	u := t.nodeClient.Endpoint(location.HostIP, "exec", location.Namespace, location.Pod, location.UID, location.Container)
	query := u.Query()
	for _, value := range req.Command {
		query.Add(nodeclient.QueryCommand, value)
	}
	query.Set(nodeclient.QueryStdin, strconv.FormatBool(req.Stdin != nil))
	query.Set(nodeclient.QueryStdout, strconv.FormatBool(req.Stdout != nil))
	query.Set(nodeclient.QueryStderr, strconv.FormatBool(!req.TTY && req.Stderr != nil))
	query.Set(nodeclient.QueryTTY, strconv.FormatBool(req.TTY))
	u.RawQuery = query.Encode()
	return t.nodeClient.StreamExec(ctx, u, nodeclient.ExecStreamOptions{
		Stdin:             req.Stdin,
		Stdout:            req.Stdout,
		Stderr:            req.Stderr,
		TTY:               req.TTY,
		TerminalSizeQueue: req.TerminalSizeQueue,
	})
}

// ExecHelper asks the target node to prepare and run one helper command.
func (t *Transport) ExecHelper(ctx context.Context, req backend.HelperExecRequest) (int, error) {
	location, err := t.locate(ctx, req.Target)
	if err != nil {
		return 1, err
	}
	u := t.nodeClient.Endpoint(location.HostIP, "helper", location.Namespace, location.Pod, location.UID, location.Container, req.Capability)
	query := u.Query()
	for _, value := range req.Command {
		query.Add(nodeclient.QueryArgument, value)
	}
	query.Set(nodeclient.QueryStdin, strconv.FormatBool(req.Stdin != nil))
	query.Set(nodeclient.QueryStdout, strconv.FormatBool(req.Stdout != nil))
	query.Set(nodeclient.QueryStderr, strconv.FormatBool(req.Stderr != nil))
	u.RawQuery = query.Encode()
	return t.nodeClient.StreamExec(ctx, u, nodeclient.ExecStreamOptions{
		Stdin:  req.Stdin,
		Stdout: req.Stdout,
		Stderr: req.Stderr,
	})
}

// PortForward opens a Pod-local port-forward through the target node.
func (t *Transport) PortForward(ctx context.Context, req backend.PortForwardRequest) (ioproxy.HalfCloser, error) {
	location, err := t.locate(ctx, req.Target)
	if err != nil {
		return nil, err
	}
	u := t.nodeClient.Endpoint(location.HostIP, "portforward", location.Namespace, location.Pod, location.UID)
	query := u.Query()
	query.Set(nodeclient.QueryPort, strconv.FormatUint(uint64(req.Port), 10))
	u.RawQuery = query.Encode()
	return t.nodeClient.PortForward(ctx, u, req.Port)
}
