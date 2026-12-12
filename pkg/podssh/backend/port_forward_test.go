package backend

import (
	"context"
	"strconv"
	"testing"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
)

func TestPortForwardRejectsInvalidPortBeforeTransport(t *testing.T) {
	backend := NewExecutor(testTransport{})
	for _, port := range []uint32{0, 65536} {
		t.Run(strconv.FormatUint(uint64(port), 10), func(t *testing.T) {
			_, err := backend.PortForward(context.Background(), PortForwardRequest{
				Target: podTargetFixture(), Host: "localhost", Port: port,
			})
			if !apierrors.IsBadRequest(err) {
				t.Fatalf("PortForward() error = %v, want BadRequest", err)
			}
		})
	}
}

func TestPortForwardRejectsNonLoopbackHost(t *testing.T) {
	backend := NewExecutor(testTransport{})
	_, err := backend.PortForward(context.Background(), PortForwardRequest{
		Target: podTargetFixture(), Host: "echo.default.svc.cluster.local", Port: 8080,
	})
	if !apierrors.IsBadRequest(err) {
		t.Fatalf("PortForward() error = %v, want BadRequest", err)
	}
}
