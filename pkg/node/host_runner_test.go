package node

import (
	"bytes"
	"context"
	"io"
	"os/exec"
	"testing"
	"time"
)

func TestNSenterRunnerRunPipesDoesNotBlockOnOpenStdin(t *testing.T) {
	runner := NewNSenterRunner(time.Second)
	stdinR, stdinW := io.Pipe()
	defer stdinW.Close()

	var stdout bytes.Buffer
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()

	cmd := exec.Command("/bin/sh", "-c", "printf ok")
	done := make(chan struct{})
	var (
		code int
		err  error
	)
	go func() {
		defer close(done)
		code, err = runner.runPipes(ctx, cmd, RunOptions{
			Stdin:  stdinR,
			Stdout: &stdout,
		})
	}()

	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("runPipes blocked waiting for open stdin after child exited")
	}
	if err != nil {
		t.Fatalf("runPipes returned error: %v", err)
	}
	if code != 0 {
		t.Fatalf("exit code = %d, want 0", code)
	}
	if stdout.String() != "ok" {
		t.Fatalf("stdout = %q, want %q", stdout.String(), "ok")
	}
}
