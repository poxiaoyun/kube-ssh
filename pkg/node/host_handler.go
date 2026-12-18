package node

import (
	"context"
	"fmt"
	"net/http"
	"strconv"

	helperpkg "xiaoshiai.cn/kube-ssh/pkg/backend/helper"
	nodeclient "xiaoshiai.cn/kube-ssh/pkg/node/client"
)

// HostHandler serves authenticated /v1/node/{nodeName}/... SPDY routes on kube-ssh-node.
type HostHandler struct {
	nodeName string
	runner   HostRunner
	helper   *HostHelperManager
}

// NewHostHandler validates options and constructs a node-side host route handler.
func NewHostHandler(nodeName string, runner HostRunner, helper *HostHelperManager) (*HostHandler, error) {
	if nodeName == "" {
		return nil, fmt.Errorf("node name is required when host mode is enabled")
	}
	if runner == nil {
		return nil, fmt.Errorf("host runner is required")
	}
	if helper == nil {
		return nil, fmt.Errorf("host helper manager is required")
	}
	return &HostHandler{
		nodeName: nodeName,
		runner:   runner,
		helper:   helper,
	}, nil
}

// Ready verifies that host execution and helper staging prerequisites are usable.
func (h *HostHandler) Ready(ctx context.Context) error {
	if err := h.runner.Check(ctx); err != nil {
		return err
	}
	return h.helper.Check()
}

// HandleExec serves POST /v1/node/{nodeName}/exec.
func (h *HostHandler) HandleExec(w http.ResponseWriter, r *http.Request) {
	if err := h.verifyNodeName(r); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	query := r.URL.Query()
	command := query[nodeclient.QueryCommand]
	if len(command) == 0 {
		http.Error(w, "command is required", http.StatusBadRequest)
		return
	}
	spec := execStreamSpec{
		Stdin:  queryBool(query, nodeclient.QueryStdin),
		Stdout: queryBool(query, nodeclient.QueryStdout),
		Stderr: queryBool(query, nodeclient.QueryStderr),
		TTY:    queryBool(query, nodeclient.QueryTTY),
	}
	serveSPDYExec(w, r, spec, func(ctx context.Context, opts RunOptions) (int, error) {
		opts.Command = command
		return h.runner.Run(ctx, opts)
	})
}

// HandleHelper serves POST /v1/node/{nodeName}/helper/{capability}.
func (h *HostHandler) HandleHelper(w http.ResponseWriter, r *http.Request) {
	if err := h.verifyNodeName(r); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	capability := r.PathValue("capability")
	if capability == helperpkg.CommandExecExtension {
		http.Error(w, "extensions are disabled on node targets", http.StatusForbidden)
		return
	}
	helperPath, err := h.helper.Prepare(r.Context(), capability)
	if err != nil {
		http.Error(w, err.Error(), http.StatusServiceUnavailable)
		return
	}
	query := r.URL.Query()
	command := append([]string{helperPath}, query[nodeclient.QueryArgument]...)
	spec := execStreamSpec{
		Stdin:  queryBool(query, nodeclient.QueryStdin),
		Stdout: queryBool(query, nodeclient.QueryStdout),
		Stderr: queryBool(query, nodeclient.QueryStderr),
		TTY:    false,
	}
	serveSPDYExec(w, r, spec, func(ctx context.Context, opts RunOptions) (int, error) {
		opts.Command = command
		return h.runner.Run(ctx, opts)
	})
}

// HandlePortForward serves POST /v1/node/{nodeName}/portforward.
func (h *HostHandler) HandlePortForward(w http.ResponseWriter, r *http.Request) {
	if err := h.verifyNodeName(r); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	port, err := strconv.ParseInt(r.URL.Query().Get(nodeclient.QueryPort), 10, 32)
	if err != nil || port < 1 || port > 65535 {
		http.Error(w, "invalid port", http.StatusBadRequest)
		return
	}
	serveSPDYPortForward(w, r, uint32(port))
}

func (h *HostHandler) verifyNodeName(r *http.Request) error {
	requested := r.PathValue("nodeName")
	if requested == "" {
		return fmt.Errorf("node name is required")
	}
	if requested != h.nodeName {
		return fmt.Errorf("node name %q does not match this node %q", requested, h.nodeName)
	}
	return nil
}
