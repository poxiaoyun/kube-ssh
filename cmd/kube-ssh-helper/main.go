package main

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/signal"
	"syscall"

	"xiaoshiai.cn/kube-ssh/pkg/podssh/backend/helper"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	command := helper.CommandVersion
	if len(os.Args) > 1 {
		command = os.Args[1]
	}

	var err error
	switch command {
	case helper.CommandVersion:
		err = runVersion()
	case helper.CommandExecExtension:
		err = helper.RunExecExtension(ctx, os.Args[2:], os.Stdin, os.Stdout, os.Stderr)
	default:
		err = fmt.Errorf("unsupported helper command: %s", command)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
}

func runVersion() error {
	return json.NewEncoder(os.Stdout).
		Encode(helper.CurrentManifest())
}
