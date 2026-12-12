package extension_test

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"xiaoshiai.cn/kube-ssh/pkg/extension"
)

func TestValidateName(t *testing.T) {
	valid := []string{
		"x11-req",
		"wayland@xiaoshiai.cn",
		"custom_channel.v1",
		"a",
		"0123456789",
	}
	for _, name := range valid {
		if err := extension.ValidateName(name); err != nil {
			t.Fatalf("ValidateName(%q) error = %v", name, err)
		}
	}

	invalid := []string{
		"",
		"../bin/sh",
		"a/b",
		"a..b",
		".hidden",
		"-leading-dash",
		"UpperCase",
		"space name",
		"null\x00byte",
	}
	for _, name := range invalid {
		if err := extension.ValidateName(name); !errors.Is(err, extension.ErrInvalidEntry) {
			t.Fatalf("ValidateName(%q) error = %v, want ErrInvalidEntry", name, err)
		}
	}
}

func TestResolveValidatesSymlinksAndPriority(t *testing.T) {
	runtimeRoot := t.TempDir()
	imageRoot := t.TempDir()
	outsideDir := t.TempDir()

	// Create valid executable in runtimeRoot/bin/x11 and symlink requests/x11-req -> ../bin/x11.
	mustWriteExecutable(t, filepath.Join(runtimeRoot, "bin", "x11"))
	mustSymlink(t, "../bin/x11", filepath.Join(runtimeRoot, "requests", "x11-req"))

	// Also create one in imageRoot to verify runtimeRoot wins priority.
	mustWriteExecutable(t, filepath.Join(imageRoot, "bin", "x11"))
	mustSymlink(t, "../bin/x11", filepath.Join(imageRoot, "requests", "x11-req"))

	// Create imageRoot-only extension.
	mustWriteExecutable(t, filepath.Join(imageRoot, "bin", "wayland"))
	mustSymlink(t, "../bin/wayland", filepath.Join(imageRoot, "subsystems", "wayland@xiaoshiai.cn"))

	// Create symlink escaping root.
	outsideBin := filepath.Join(outsideDir, "evil")
	mustWriteExecutable(t, outsideBin)
	mustSymlink(t, outsideBin, filepath.Join(runtimeRoot, "requests", "escape"))

	// Create non-executable regular file.
	nonExec := filepath.Join(runtimeRoot, "requests", "noexec")
	if err := os.MkdirAll(filepath.Dir(nonExec), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(nonExec, []byte("#!/bin/sh\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	roots := []string{runtimeRoot, imageRoot}

	got, err := extension.Resolve(roots, extension.KindRequests, "x11-req")
	if err != nil {
		t.Fatalf("Resolve(x11-req) error = %v", err)
	}
	wantRuntime, _ := filepath.EvalSymlinks(filepath.Join(runtimeRoot, "bin", "x11"))
	if got != wantRuntime {
		t.Fatalf("Resolve(x11-req) = %q, want %q", got, wantRuntime)
	}

	gotWayland, err := extension.Resolve(roots, extension.KindSubsystems, "wayland@xiaoshiai.cn")
	if err != nil {
		t.Fatalf("Resolve(wayland) error = %v", err)
	}
	wantImage, _ := filepath.EvalSymlinks(filepath.Join(imageRoot, "bin", "wayland"))
	if gotWayland != wantImage {
		t.Fatalf("Resolve(wayland) = %q, want %q", gotWayland, wantImage)
	}

	if _, err := extension.Resolve(roots, extension.KindRequests, "escape"); !errors.Is(err, extension.ErrInvalidEntry) {
		t.Fatalf("Resolve(escape) error = %v, want ErrInvalidEntry", err)
	}
	if _, err := extension.Resolve(roots, extension.KindRequests, "noexec"); !errors.Is(err, extension.ErrInvalidEntry) {
		t.Fatalf("Resolve(noexec) error = %v, want ErrInvalidEntry", err)
	}
	if _, err := extension.Resolve(roots, extension.KindSubsystems, "missing"); !errors.Is(err, extension.ErrNotFound) {
		t.Fatalf("Resolve(missing) error = %v, want ErrNotFound", err)
	}
}

func mustWriteExecutable(t *testing.T, path string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("#!/bin/sh\nexit 0\n"), 0o755); err != nil {
		t.Fatal(err)
	}
}

func mustSymlink(t *testing.T, target, link string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(link), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
}
