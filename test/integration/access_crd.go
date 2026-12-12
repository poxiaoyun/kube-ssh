//go:build integration

package integration

import (
	"fmt"
	"path/filepath"
	"time"
)

func (f *Framework) InstallAccessCRD() {
	f.T.Helper()
	if err := ensureAccessCRD(f.Kubeconfig); err != nil {
		f.T.Fatal(err)
	}
}

func ensureAccessCRD(kubeconfig string) error {
	crdPath := filepath.Join("..", "..", "deploy", "kube-ssh", "crds", "ssh.xiaoshiai.cn_accesses.yaml")
	result := runCommand(30*time.Second, "kubectl", []string{"apply", "-f", crdPath}, nil, map[string]string{"KUBECONFIG": kubeconfig})
	if result.Code != 0 {
		return fmt.Errorf("install Access CRD failed:\n%s", result.Dump())
	}
	return nil
}

func (f *Framework) WaitAccessReady(name string, timeout time.Duration) {
	f.T.Helper()
	timeoutArg := fmt.Sprintf("--timeout=%s", timeout)
	result := f.Kubectl("-n", f.Namespace, "wait", "--for=condition=Ready", "access/"+name, timeoutArg)
	if result.Code == 0 {
		return
	}
	describe := f.Kubectl("-n", f.Namespace, "get", "access/"+name, "-o", "yaml")
	f.T.Fatalf("access/%s not ready:\n%s\n%s", name, result.Dump(), describe.Dump())
}
