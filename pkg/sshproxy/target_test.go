package sshproxy_test

import (
	"context"
	"testing"
	"time"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"xiaoshiai.cn/kube-ssh/pkg/sshproxy"
	"xiaoshiai.cn/kube-ssh/pkg/target"
)

func TestConnectorRejectsMalformedTargets(t *testing.T) {
	for name, tgt := range map[string]*target.Target{
		"missing":        nil,
		"other kind":     {Kind: target.KindPod},
		"missing Access": {Kind: target.KindExternalSSH},
	} {
		t.Run(name, func(t *testing.T) {
			connector := sshproxy.NewConnector(&connectorSource{}, time.Second)
			if _, err := connector.Connect(context.Background(), tgt); !apierrors.IsBadRequest(err) {
				t.Fatalf("Connect() error = %v, want BadRequest", err)
			}
		})
	}
}
