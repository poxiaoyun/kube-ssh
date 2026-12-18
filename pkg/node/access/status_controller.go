package nodeaccess

import (
	"context"
	"fmt"
	"log/slog"
	"reflect"
	"sync"

	apimeta "k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/labels"
	corelisters "k8s.io/client-go/listers/core/v1"
	"k8s.io/client-go/tools/cache"
	sshv1 "xiaoshiai.cn/kube-ssh/apis/ssh/v1"
	"xiaoshiai.cn/kube-ssh/pkg/node/target"
)

// StatusUpdater persists NodeAccess status subresource updates.
type StatusUpdater func(ctx context.Context, na *sshv1.NodeAccess) (*sshv1.NodeAccess, error)

// StatusController reconciles NodeAccess.Status in response to NodeAccess,
// Node, and Secret informer events.
type StatusController struct {
	cache     *PolicyCache
	nodes     corelisters.NodeLister
	update    StatusUpdater
	endpoints []sshv1.AccessStatusEndpoint

	mu      sync.Mutex
	queue   chan string
	pending map[string]struct{}
}

// NewStatusController constructs a NodeAccess status controller.
func NewStatusController(policyCache *PolicyCache, nodes corelisters.NodeLister, update StatusUpdater, endpoints []sshv1.AccessStatusEndpoint) *StatusController {
	return &StatusController{
		cache:     policyCache,
		nodes:     nodes,
		update:    update,
		endpoints: append([]sshv1.AccessStatusEndpoint(nil), endpoints...),
		queue:     make(chan string, 256),
		pending:   make(map[string]struct{}),
	}
}

// Start runs the status reconciliation worker until ctx is cancelled.
func (c *StatusController) Start(ctx context.Context) {
	c.enqueueAll()
	go func() {
		for {
			select {
			case <-ctx.Done():
				return
			case name := <-c.queue:
				c.mu.Lock()
				delete(c.pending, name)
				c.mu.Unlock()
				if err := c.reconcile(ctx, name); err != nil {
					slog.WarnContext(ctx, "reconcile NodeAccess status", "node_access", name, "err", err)
				}
			}
		}
	}()
}

// NodeAccessEventHandler returns an informer handler for NodeAccess changes.
func (c *StatusController) NodeAccessEventHandler() cache.ResourceEventHandler {
	enqueue := func(obj any) {
		if na, ok := obj.(*sshv1.NodeAccess); ok {
			c.enqueue(na.Name)
		}
	}
	return cache.ResourceEventHandlerFuncs{
		AddFunc:    enqueue,
		UpdateFunc: func(_, newObj any) { enqueue(newObj) },
	}
}

// NodeEventHandler returns an informer handler that re-reconciles NodeAccess
// status when cluster Nodes change.
func (c *StatusController) NodeEventHandler() cache.ResourceEventHandler {
	return cache.ResourceEventHandlerFuncs{
		AddFunc:    func(any) { c.enqueueAll() },
		UpdateFunc: func(_, _ any) { c.enqueueAll() },
		DeleteFunc: func(any) { c.enqueueAll() },
	}
}

// SecretEventHandler returns an informer handler that re-reconciles NodeAccess
// status when referenced Secrets change.
func (c *StatusController) SecretEventHandler() cache.ResourceEventHandler {
	return cache.ResourceEventHandlerFuncs{
		AddFunc:    func(any) { c.enqueueAll() },
		UpdateFunc: func(_, _ any) { c.enqueueAll() },
		DeleteFunc: func(any) { c.enqueueAll() },
	}
}

func (c *StatusController) enqueue(name string) {
	if name == "" {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if _, exists := c.pending[name]; exists {
		return
	}
	select {
	case c.queue <- name:
		c.pending[name] = struct{}{}
	default:
	}
}

func (c *StatusController) enqueueAll() {
	items, err := c.cache.List(context.Background())
	if err != nil {
		return
	}
	for _, item := range items {
		c.enqueue(item.Name)
	}
}

func (c *StatusController) reconcile(ctx context.Context, name string) error {
	na, err := c.cache.Get(ctx, name)
	if err != nil {
		return nil
	}
	desired := c.computeStatus(na)
	if reflect.DeepEqual(na.Status, desired) {
		return nil
	}
	updated := na.DeepCopy()
	updated.Status = desired
	_, err = c.update(ctx, updated)
	return err
}

func (c *StatusController) computeStatus(na *sshv1.NodeAccess) sshv1.NodeAccessStatus {
	status := sshv1.NodeAccessStatus{
		ObservedGeneration: na.Generation,
		Conditions:         append([]metav1.Condition(nil), na.Status.Conditions...),
	}
	if len(c.endpoints) > 0 {
		status.Endpoints = make([]sshv1.AccessStatusEndpoint, 0, len(c.endpoints))
		for _, ep := range c.endpoints {
			status.Endpoints = append(status.Endpoints, sshv1.AccessStatusEndpoint{
				Address:  ep.Address,
				Username: nodetarget.LocatorPrefix + na.Name + "~<node>",
			})
		}
	}

	validCond := metav1.Condition{
		Type:               sshv1.AccessConditionValid,
		Status:             metav1.ConditionTrue,
		ObservedGeneration: na.Generation,
		Reason:             "Valid",
		Message:            "NodeAccess specification and credentials are valid",
	}
	if err := c.cache.Validate(na); err != nil {
		validCond.Status = metav1.ConditionFalse
		validCond.Reason = "Invalid"
		validCond.Message = err.Error()
	}
	apimeta.SetStatusCondition(&status.Conditions, validCond)

	var matchedReady int32
	if c.nodes != nil {
		allNodes, err := c.nodes.List(labels.Everything())
		if err != nil {
			allNodes = nil
		}
		for _, node := range allNodes {
			if MatchNode(na, node) && nodetarget.IsReady(node) && nodetarget.InternalIP(node) != "" {
				matchedReady++
			}
		}
	}
	status.MatchedNodes = matchedReady

	readyCond := metav1.Condition{
		Type:               sshv1.AccessConditionReady,
		ObservedGeneration: na.Generation,
	}
	switch {
	case validCond.Status != metav1.ConditionTrue:
		readyCond.Status = metav1.ConditionFalse
		readyCond.Reason = "Invalid"
		readyCond.Message = validCond.Message
	case matchedReady == 0:
		readyCond.Status = metav1.ConditionFalse
		readyCond.Reason = "NoReadyNodes"
		readyCond.Message = "no Ready Nodes with an InternalIP match this NodeAccess"
	default:
		readyCond.Status = metav1.ConditionTrue
		readyCond.Reason = "Ready"
		readyCond.Message = fmt.Sprintf("%d Ready Node(s) matched", matchedReady)
	}
	apimeta.SetStatusCondition(&status.Conditions, readyCond)
	return status
}
