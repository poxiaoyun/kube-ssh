// Package helper implements the target-container companion protocol and commands.
package helper

import (
	"encoding/json"
	"fmt"
	"runtime"

	protocol "xiaoshiai.cn/kube-ssh/extension-protocol"
	"xiaoshiai.cn/kube-ssh/pkg/version"
)

// ProtocolVersion identifies the helper command and stream contract.
const ProtocolVersion = protocol.Version

const (
	CommandVersion       = "version"
	CommandExecExtension = "exec-extension"
	// CommandSFTP serves SFTP over the helper's stdio.
	CommandSFTP = "sftp"
	// CommandSCP serves the legacy SCP protocol over the helper's stdio.
	CommandSCP = "scp"
	// CommandDial connects the helper's stdio to a TCP destination.
	CommandDial = "dial"
	// CommandAgent listens for forwarded SSH agent connections.
	CommandAgent = "agent"
	// CommandForward listens for forwarded TCP connections.
	CommandForward = "forward"
	// CommandX11 listens for forwarded X11 display connections.
	CommandX11 = "x11"

	CapabilityExecExtension = "exec-extension"
)

// Manifest is the helper version command's wire representation.
type Manifest struct {
	Version         string   `json:"version"`
	Commit          string   `json:"commit"`
	BuildDate       string   `json:"buildDate,omitempty"`
	OS              string   `json:"os"`
	Arch            string   `json:"arch"`
	ProtocolVersion string   `json:"protocol"`
	Capabilities    []string `json:"capabilities"`
}

// CurrentManifest describes the helper build and the protocol capabilities
// available to its peer.
func CurrentManifest() Manifest {
	info := version.Get()
	return Manifest{
		Version:         info.GitVersion,
		Commit:          info.GitCommit,
		BuildDate:       info.BuildDate,
		OS:              runtime.GOOS,
		Arch:            runtime.GOARCH,
		ProtocolVersion: ProtocolVersion,
		Capabilities:    Capabilities(),
	}
}

// Capabilities returns an independent list of the helper's supported operations.
func Capabilities() []string {
	return []string{CapabilityExecExtension, CommandSFTP, CommandSCP, CommandDial, CommandAgent, CommandForward, CommandX11}
}

// VerifyManifest decodes the JSON output of "kube-ssh-helper version" and
// verifies that its protocol version is supported.
func VerifyManifest(raw []byte) error {
	var actual Manifest
	if err := json.Unmarshal(raw, &actual); err != nil {
		return fmt.Errorf("decode helper version: %w", err)
	}
	return ValidateManifest(actual)
}

// ValidateManifest checks that actual advertises the supported helper protocol
// version.
func ValidateManifest(actual Manifest) error {
	if actual.ProtocolVersion != ProtocolVersion {
		return fmt.Errorf("helper protocol %q is not supported; want %q", actual.ProtocolVersion, ProtocolVersion)
	}
	return nil
}
