package extension

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

const (
	// DefaultRuntimeExtensionRoot is the highest-priority extension root,
	// typically populated by an initContainer and mounted readOnly: true into
	// the target.
	DefaultRuntimeExtensionRoot = "/run/kube-ssh/extensions"
	// DefaultImageExtensionRoot is the fallback extension root for image-baked
	// extensions.
	DefaultImageExtensionRoot = "/usr/libexec/kube-ssh/extensions"

	maxEntryNameLength = 128
)

var (
	// ErrNotFound indicates that no matching executable extension exists in the
	// configured extension roots.
	ErrNotFound = errors.New("extension not found")
	// ErrInvalidEntry indicates that an extension kind, name, or resolved path
	// violates extension security rules.
	ErrInvalidEntry = errors.New("invalid extension entry")
)

// DefaultExtensionRoots returns an independent slice of the default extension
// roots in search priority order.
func DefaultExtensionRoots() []string {
	return []string{DefaultRuntimeExtensionRoot, DefaultImageExtensionRoot}
}

// ValidateKind checks whether kind is one of the supported extension
// subdirectories.
func ValidateKind(kind string) error {
	switch kind {
	case KindRequests, KindSubsystems, KindChannels:
		return nil
	default:
		return fmt.Errorf("%w: unsupported kind %q", ErrInvalidEntry, kind)
	}
}

// ValidateName verifies that name matches ^[a-z0-9][a-z0-9._@-]{0,127}$ and
// contains no path separators or parent directory segments.
func ValidateName(name string) error {
	if len(name) == 0 || len(name) > maxEntryNameLength {
		return fmt.Errorf("%w: invalid name length %d", ErrInvalidEntry, len(name))
	}
	if !isLowerAlnum(name[0]) {
		return fmt.Errorf("%w: name %q must start with [a-z0-9]", ErrInvalidEntry, name)
	}
	if strings.Contains(name, "..") {
		return fmt.Errorf("%w: name %q must not contain '..'", ErrInvalidEntry, name)
	}
	for i := 1; i < len(name); i++ {
		if !isNameChar(name[i]) {
			return fmt.Errorf("%w: name %q contains disallowed byte %q", ErrInvalidEntry, name, name[i])
		}
	}
	return nil
}

// Resolve locates the executable binary for kind and name within roots.
// Symlinks are resolved and rejected if they escape their extension root or point
// to a non-regular or non-executable file.
func Resolve(roots []string, kind, name string) (string, error) {
	if err := ValidateKind(kind); err != nil {
		return "", err
	}
	if err := ValidateName(name); err != nil {
		return "", err
	}
	if len(roots) == 0 {
		roots = DefaultExtensionRoots()
	}
	for _, root := range roots {
		if root == "" {
			continue
		}
		resolvedRoot, err := filepath.EvalSymlinks(root)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				continue
			}
			return "", fmt.Errorf("resolve extension root %q: %w", root, err)
		}
		resolvedRoot = filepath.Clean(resolvedRoot)
		candidate := filepath.Join(resolvedRoot, kind, name)
		if _, err := os.Lstat(candidate); err != nil {
			if errors.Is(err, os.ErrNotExist) {
				continue
			}
			return "", fmt.Errorf("stat extension entry %q: %w", candidate, err)
		}
		resolvedTarget, err := filepath.EvalSymlinks(candidate)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				return "", fmt.Errorf("%w: broken symlink for %s/%s", ErrNotFound, kind, name)
			}
			return "", fmt.Errorf("resolve extension symlink %q: %w", candidate, err)
		}
		resolvedTarget = filepath.Clean(resolvedTarget)
		if !isWithinRoot(resolvedRoot, resolvedTarget) {
			return "", fmt.Errorf("%w: %s/%s escapes extension root", ErrInvalidEntry, kind, name)
		}
		info, err := os.Stat(resolvedTarget)
		if err != nil {
			return "", fmt.Errorf("stat extension binary %q: %w", resolvedTarget, err)
		}
		if !info.Mode().IsRegular() {
			return "", fmt.Errorf("%w: %s/%s is not a regular file", ErrInvalidEntry, kind, name)
		}
		if info.Mode().Perm()&0o111 == 0 {
			return "", fmt.Errorf("%w: %s/%s is not executable", ErrInvalidEntry, kind, name)
		}
		return resolvedTarget, nil
	}
	return "", fmt.Errorf("%w: %s/%s", ErrNotFound, kind, name)
}

func isWithinRoot(root, target string) bool {
	rel, err := filepath.Rel(root, target)
	if err != nil {
		return false
	}
	if rel == "." || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) || filepath.IsAbs(rel) {
		return false
	}
	return true
}

func isLowerAlnum(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= '0' && b <= '9')
}

func isNameChar(b byte) bool {
	return isLowerAlnum(b) || b == '.' || b == '_' || b == '@' || b == '-'
}
