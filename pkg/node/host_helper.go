package node

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"syscall"
	"time"

	"golang.org/x/sync/singleflight"
	"golang.org/x/sys/unix"
	helperpkg "xiaoshiai.cn/kube-ssh/pkg/backend/helper"
)

const (
	// DefaultHostHelperDir is the default writable hostPath directory for
	// staging kube-ssh-helper on the Node.
	DefaultHostHelperDir = "/var/lib/kube-ssh/helper"

	hostHelperPrepareTimeout = time.Minute
)

// HostHelperManager stages and verifies the static kube-ssh-helper binary in a
// root-only host directory for execution in host namespaces.
type HostHelperManager struct {
	runner     HostRunner
	stagingDir string
	manifest   helperpkg.Manifest
	load       func() ([]byte, error)

	mu       sync.RWMutex
	ready    string
	inflight singleflight.Group
}

// NewHostHelperManager constructs a HostHelperManager that reads the helper
// binary from localPath and stages it into stagingDir.
func NewHostHelperManager(runner HostRunner, localPath, stagingDir string) *HostHelperManager {
	if stagingDir == "" {
		stagingDir = DefaultHostHelperDir
	}
	m := &HostHelperManager{
		runner:     runner,
		stagingDir: stagingDir,
		manifest:   helperpkg.CurrentManifest(),
	}
	m.load = sync.OnceValues(func() ([]byte, error) {
		if localPath == "" {
			return nil, fmt.Errorf("helper path is required")
		}
		return os.ReadFile(localPath)
	})
	return m
}

// Check verifies that the staging directory exists, is not a symlink, is
// root-owned when running as root, has 0700 permissions, and is not on a
// noexec mount.
func (m *HostHelperManager) Check() error {
	if err := os.MkdirAll(m.stagingDir, 0o700); err != nil {
		return fmt.Errorf("create host helper dir %q: %w", m.stagingDir, err)
	}
	info, err := os.Lstat(m.stagingDir)
	if err != nil {
		return fmt.Errorf("stat host helper dir %q: %w", m.stagingDir, err)
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
		return fmt.Errorf("host helper dir %q must be a real directory", m.stagingDir)
	}
	if os.Geteuid() == 0 {
		if stat, ok := info.Sys().(*syscall.Stat_t); ok && stat.Uid != 0 {
			return fmt.Errorf("host helper dir %q must be owned by root (uid 0), got uid %d", m.stagingDir, stat.Uid)
		}
	}
	if err := os.Chmod(m.stagingDir, 0o700); err != nil {
		return fmt.Errorf("chmod host helper dir %q: %w", m.stagingDir, err)
	}
	var fs unix.Statfs_t
	if err := unix.Statfs(m.stagingDir, &fs); err != nil {
		return fmt.Errorf("statfs host helper dir %q: %w", m.stagingDir, err)
	}
	if fs.Flags&unix.ST_NOEXEC != 0 {
		return fmt.Errorf("host helper dir %q is mounted noexec", m.stagingDir)
	}
	return nil
}

// Prepare ensures the version-matched helper is staged in the host directory,
// verifies its identity and capabilities inside host namespaces, and returns
// its absolute path.
func (m *HostHelperManager) Prepare(ctx context.Context, capability string) (string, error) {
	if capability == helperpkg.CommandExecExtension {
		return "", fmt.Errorf("helper capability %q is disabled on node targets", capability)
	}
	if !slices.Contains(m.manifest.Capabilities, capability) {
		return "", fmt.Errorf("helper does not advertise capability %q", capability)
	}
	m.mu.RLock()
	cached := m.ready
	m.mu.RUnlock()
	if cached != "" {
		if _, err := os.Stat(cached); err != nil {
			cached = ""
		}
	}
	if cached != "" {
		return cached, nil
	}

	result := m.inflight.DoChan("host-helper", func() (any, error) {
		prepareCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), hostHelperPrepareTimeout)
		defer cancel()
		if err := m.Check(); err != nil {
			return nil, err
		}
		targetPath := m.stagedPath()
		if err := m.stageAtomic(targetPath); err != nil {
			return nil, err
		}
		if err := m.probe(prepareCtx, targetPath); err != nil {
			return nil, fmt.Errorf("verify host helper: %w", err)
		}
		m.mu.Lock()
		m.ready = targetPath
		m.mu.Unlock()
		return targetPath, nil
	})

	select {
	case <-ctx.Done():
		return "", ctx.Err()
	case completed := <-result:
		if completed.Err != nil {
			return "", completed.Err
		}
		return completed.Val.(string), nil
	}
}

func (m *HostHelperManager) stagedPath() string {
	sum := sha256.Sum256([]byte("host\x00" + m.manifest.Version + "\x00" + m.manifest.Commit))
	return filepath.Join(m.stagingDir, "kube-ssh-helper-"+hex.EncodeToString(sum[:])[:32])
}

func (m *HostHelperManager) stageAtomic(targetPath string) error {
	data, err := m.load()
	if err != nil {
		return fmt.Errorf("read helper binary: %w", err)
	}
	tmpFile, err := os.CreateTemp(m.stagingDir, ".kube-ssh-helper-*")
	if err != nil {
		return fmt.Errorf("create temp host helper: %w", err)
	}
	tmpName := tmpFile.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpName)
		}
	}()
	if err := tmpFile.Chmod(0o700); err != nil {
		_ = tmpFile.Close()
		return fmt.Errorf("chmod temp host helper: %w", err)
	}
	if _, err := tmpFile.Write(data); err != nil {
		_ = tmpFile.Close()
		return fmt.Errorf("write temp host helper: %w", err)
	}
	if err := tmpFile.Close(); err != nil {
		return fmt.Errorf("close temp host helper: %w", err)
	}
	if err := os.Rename(tmpName, targetPath); err != nil {
		return fmt.Errorf("rename host helper: %w", err)
	}
	cleanup = false
	return nil
}

func (m *HostHelperManager) probe(ctx context.Context, targetPath string) error {
	var stdout, stderr bytes.Buffer
	code, err := m.runner.Run(ctx, RunOptions{
		Command: []string{targetPath, helperpkg.CommandVersion},
		Stdout:  &stdout,
		Stderr:  &stderr,
	})
	if err != nil {
		return fmt.Errorf("probe host helper version: %w", err)
	}
	if code != 0 {
		return fmt.Errorf("host helper version exited with %d: %s", code, bytes.TrimSpace(stderr.Bytes()))
	}
	return helperpkg.VerifyManifest(stdout.Bytes())
}
