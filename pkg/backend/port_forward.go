package backend

import "strings"

// IsPodLoopbackHost reports whether host identifies the Pod's own loopback.
func IsPodLoopbackHost(host string) bool {
	switch strings.ToLower(host) {
	case "", "localhost", "127.0.0.1", "::1":
		return true
	default:
		return false
	}
}
