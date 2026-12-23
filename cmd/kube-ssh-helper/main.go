package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/signal"
	"syscall"

	"xiaoshiai.cn/kube-ssh/extension-protocol"
	"xiaoshiai.cn/kube-ssh/pkg/backend/helper"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	command := helper.CommandVersion
	if len(os.Args) > 1 {
		command = os.Args[1]
	}

	var err error
	exitCode := 2
	switch command {
	case helper.CommandVersion:
		err = runVersion()
	case helper.CommandExecExtension:
		err = helper.RunExecExtension(ctx, os.Args[2:], os.Stdin, os.Stdout, os.Stderr)
	case helper.CommandSFTP, helper.CommandSCP, helper.CommandDial:
		exitCode = 1
		err = helper.RunRawCommand(ctx, command, os.Args[2:], os.Stdin, os.Stdout)
	case helper.CommandAgent, helper.CommandForward, helper.CommandX11:
		err = helper.RunListener(ctx, command, extensionprotocol.NewStdioConn(os.Stdin, os.Stdout))
	default:
		err = fmt.Errorf("unsupported helper command: %s", command)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		var exit interface{ ExitCode() int }
		if errors.As(err, &exit) && exit.ExitCode() >= 0 {
			exitCode = exit.ExitCode()
		}
		os.Exit(exitCode)
	}
}

func runVersion() error {
	return json.NewEncoder(os.Stdout).
		Encode(helper.CurrentManifest())
}
