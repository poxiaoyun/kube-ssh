// Package sshproxy establishes upstream SSH transports for External Access
// targets.
package sshproxy

import (
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"xiaoshiai.cn/kube-ssh/pkg/target"
)

// parseTarget returns the External Access binding a target carries.
func parseTarget(tgt *target.Target) (*target.ExternalBinding, error) {
	if tgt == nil || tgt.Kind != target.KindExternalSSH || tgt.Access == nil || tgt.External == nil {
		return nil, apierrors.NewBadRequest("ssh target requires a bound Access and endpoint")
	}
	external := tgt.External
	if tgt.Access.Namespace == "" || tgt.Access.Name == "" || external.Endpoint == "" || external.AccessUID == "" {
		return nil, apierrors.NewBadRequest("ssh target requires a bound Access and endpoint")
	}
	return external, nil
}
