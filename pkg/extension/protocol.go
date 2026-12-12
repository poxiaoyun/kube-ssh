// Package extension resolves container extension entries and validates their effects.
package extension

const (
	// KindRequests is the directory for SSH session request entries.
	KindRequests = "requests"
	// KindSubsystems is the directory for SSH subsystem entries.
	KindSubsystems = "subsystems"
	// KindChannels is the directory for SSH channel entries.
	KindChannels = "channels"
)
