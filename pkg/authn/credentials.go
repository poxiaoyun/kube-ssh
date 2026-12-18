package authn

import (
	"crypto/subtle"
	"fmt"
	"strings"

	cryptossh "golang.org/x/crypto/ssh"
)

// CredentialEntry holds one resolved policy credential's accepted password
// tokens and OpenSSH authorized_keys lines.
type CredentialEntry struct {
	// Username is the stable credential identifier within its owning policy.
	Username string
	// Passwords are accepted opaque password tokens.
	Passwords []string
	// PublicKeys are accepted OpenSSH authorized_keys lines.
	PublicKeys []string
}

// ValidateCredentialEntries checks that every entry has a unique non-empty
// Username, every public key line parses, and no password token or public key
// maps to more than one Username within owner.
func ValidateCredentialEntries(owner string, entries []CredentialEntry) error {
	if err := validateCredentialUsernames(owner, entries); err != nil {
		return err
	}
	seenPasswords := make(map[string]string)
	seenKeys := make(map[string]string)
	for _, entry := range entries {
		for _, pw := range entry.Passwords {
			if pw == "" {
				continue
			}
			if prev, exists := seenPasswords[pw]; exists && prev != entry.Username {
				return fmt.Errorf("duplicate password token across credentials %q and %q in %s", prev, entry.Username, owner)
			}
			seenPasswords[pw] = entry.Username
		}
		for _, line := range entry.PublicKeys {
			fp, ok, err := parsePublicKeyFingerprint(line)
			if err != nil {
				return fmt.Errorf("credential %q in %s contains an invalid public key: %w", entry.Username, owner, err)
			}
			if !ok {
				continue
			}
			if prev, exists := seenKeys[fp]; exists && prev != entry.Username {
				return fmt.Errorf("duplicate public key across credentials %q and %q in %s", prev, entry.Username, owner)
			}
			seenKeys[fp] = entry.Username
		}
	}
	return nil
}

// MatchCredentialPassword matches token against entries using constant-time
// comparison and returns the matching entry index, ErrNotProvided when none
// matches, or an error when multiple entries match or usernames are invalid.
func MatchCredentialPassword(owner string, entries []CredentialEntry, token string) (int, error) {
	if token == "" {
		return -1, ErrNotProvided
	}
	if err := validateCredentialUsernames(owner, entries); err != nil {
		return -1, err
	}
	matches := make([]int, 0, 1)
	for i, entry := range entries {
		for _, value := range entry.Passwords {
			if value != "" && subtle.ConstantTimeCompare([]byte(value), []byte(token)) == 1 {
				matches = append(matches, i)
				break
			}
		}
	}
	return selectSingleMatch(owner, "password", matches)
}

// MatchCredentialPublicKey matches pubkey against entries by SHA-256
// fingerprint and returns the matching entry index, ErrNotProvided when none
// matches, or an error when multiple entries match or any key is invalid.
func MatchCredentialPublicKey(owner string, entries []CredentialEntry, pubkey cryptossh.PublicKey) (int, error) {
	if pubkey == nil {
		return -1, ErrNotProvided
	}
	if err := validateCredentialUsernames(owner, entries); err != nil {
		return -1, err
	}
	want := cryptossh.FingerprintSHA256(pubkey)
	matches := make([]int, 0, 1)
	for i, entry := range entries {
		matched := false
		for _, line := range entry.PublicKeys {
			fp, ok, err := parsePublicKeyFingerprint(line)
			if err != nil {
				return -1, fmt.Errorf("credential %q in %s contains an invalid public key: %w", entry.Username, owner, err)
			}
			if ok && fp == want {
				matched = true
			}
		}
		if matched {
			matches = append(matches, i)
		}
	}
	return selectSingleMatch(owner, "public key", matches)
}

func validateCredentialUsernames(owner string, entries []CredentialEntry) error {
	seen := make(map[string]struct{}, len(entries))
	for _, entry := range entries {
		if entry.Username == "" {
			return fmt.Errorf("%s has a credential without username", owner)
		}
		if _, exists := seen[entry.Username]; exists {
			return fmt.Errorf("%s has duplicate credential username %q", owner, entry.Username)
		}
		seen[entry.Username] = struct{}{}
	}
	return nil
}

func selectSingleMatch(owner, kind string, matches []int) (int, error) {
	switch len(matches) {
	case 0:
		return -1, ErrNotProvided
	case 1:
		return matches[0], nil
	default:
		return -1, fmt.Errorf("%s maps to multiple credential identities in %s", kind, owner)
	}
}

func parsePublicKeyFingerprint(line string) (string, bool, error) {
	trimmed := strings.TrimSpace(line)
	if trimmed == "" || strings.HasPrefix(trimmed, "#") {
		return "", false, nil
	}
	parsed, _, _, _, err := cryptossh.ParseAuthorizedKey([]byte(trimmed))
	if err != nil {
		return "", false, err
	}
	return cryptossh.FingerprintSHA256(parsed), true, nil
}
