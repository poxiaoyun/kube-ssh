package helper

import (
	"bytes"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestRunExecExtensionStreamsAndRejectsMissingEntry(t *testing.T) {
	root := t.TempDir()
	requests := filepath.Join(root, "requests")
	if err := os.MkdirAll(requests, 0o755); err != nil {
		t.Fatal(err)
	}
	script := filepath.Join(requests, "echo")
	if err := os.WriteFile(script, []byte("#!/bin/sh\ntrap 'exit 0' TERM\ncat\n"), 0o755); err != nil {
		t.Fatal(err)
	}

	var stdout, stderr bytes.Buffer
	stdinReader, stdinWriter := io.Pipe()
	go func() {
		_, _ = stdinWriter.Write([]byte("hello"))
		time.Sleep(100 * time.Millisecond)
		_ = stdinWriter.Close()
	}()
	err := RunExecExtension(t.Context(), []string{
		"--kind", "requests",
		"--name", "echo",
		"--extension-root", root,
		"--grace-period", "100ms",
	}, stdinReader, &stdout, &stderr)
	if err != nil {
		t.Fatalf("RunExecExtension() error = %v\nstderr: %s", err, stderr.String())
	}
	if stdout.String() != "hello" {
		t.Fatalf("stdout = %q, want hello", stdout.String())
	}

	err = RunExecExtension(t.Context(), []string{
		"--kind", "requests",
		"--name", "missing",
		"--extension-root", root,
	}, strings.NewReader(""), &stdout, &stderr)
	if err == nil {
		t.Fatal("RunExecExtension(missing) error = nil, want error")
	}
}
