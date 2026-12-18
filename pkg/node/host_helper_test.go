package node_test

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"xiaoshiai.cn/kube-ssh/pkg/node"
)

type nopHostRunner struct{}

func (nopHostRunner) Check(context.Context) error                       { return nil }
func (nopHostRunner) Run(context.Context, node.RunOptions) (int, error) { return 0, nil }

func TestHostHelperManagerCheckRejectsSymlinkAndEnforcesMode(t *testing.T) {
	dir := t.TempDir()
	realDir := filepath.Join(dir, "real")
	if err := os.MkdirAll(realDir, 0o755); err != nil {
		t.Fatal(err)
	}
	linkDir := filepath.Join(dir, "link")
	if err := os.Symlink(realDir, linkDir); err != nil {
		t.Fatal(err)
	}

	mgrLink := node.NewHostHelperManager(nopHostRunner{}, filepath.Join(dir, "helper"), linkDir)
	if err := mgrLink.Check(); err == nil {
		t.Fatal("Check() accepted a symlink staging directory")
	}

	mgrReal := node.NewHostHelperManager(nopHostRunner{}, filepath.Join(dir, "helper"), realDir)
	if err := mgrReal.Check(); err != nil {
		t.Fatalf("Check() on real dir error = %v", err)
	}
	info, err := os.Stat(realDir)
	if err != nil {
		t.Fatal(err)
	}
	if perm := info.Mode().Perm(); perm != 0o700 {
		t.Fatalf("staging dir perm = %o, want 0700", perm)
	}
}
