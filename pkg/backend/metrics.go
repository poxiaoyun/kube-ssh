package backend

import (
	"context"
	"time"

	"xiaoshiai.cn/kube-ssh/pkg/ioproxy"
	"xiaoshiai.cn/kube-ssh/pkg/metrics"
)

const (
	operationExec        = "exec"
	operationHelperExec  = "helper_exec"
	operationPortForward = "port_forward"
)

// WithMetrics records each completed backend operation; a nil recorder disables recording.
func WithMetrics(next Backend, recorder metrics.BackendRecorder) Backend {
	if recorder == nil {
		recorder = metrics.NopRecorder{}
	}
	return &metricsBackend{next: next, recorder: recorder}
}

type metricsBackend struct {
	next     Backend
	recorder metrics.BackendRecorder
}

func (b *metricsBackend) Exec(ctx context.Context, req ExecRequest) (int, error) {
	start := time.Now()
	exitCode, err := b.next.Exec(ctx, req)
	b.recorder.BackendOperationFinished(operationExec, backendResult(exitCode, err), time.Since(start))
	return exitCode, err
}

func (b *metricsBackend) ExecHelper(ctx context.Context, req HelperExecRequest) (int, error) {
	start := time.Now()
	exitCode, err := b.next.ExecHelper(ctx, req)
	b.recorder.BackendOperationFinished(operationHelperExec, backendResult(exitCode, err), time.Since(start))
	return exitCode, err
}

func (b *metricsBackend) PortForward(ctx context.Context, req PortForwardRequest) (ioproxy.HalfCloser, error) {
	start := time.Now()
	stream, err := b.next.PortForward(ctx, req)
	b.recorder.BackendOperationFinished(operationPortForward, errorResult(err), time.Since(start))
	return stream, err
}

func backendResult(exitCode int, err error) string {
	if err != nil {
		return metrics.ResultError
	}
	if exitCode != 0 {
		return metrics.ResultNonzeroExit
	}
	return metrics.ResultSuccess
}

func errorResult(err error) string {
	if err != nil {
		return metrics.ResultError
	}
	return metrics.ResultSuccess
}
