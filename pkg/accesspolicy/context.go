package accesspolicy

import "xiaoshiai.cn/kube-ssh/pkg/authn"

const (
	// CredentialTypePassword is a password credential on an Access.
	CredentialTypePassword = "password"
	// CredentialTypePublicKey is a public key credential on an Access.
	CredentialTypePublicKey = "publickey"
)

func matchUser(match *CredentialMatch) authn.UserInfo {
	return authn.UserInfo{
		ID:     match.Credential.UID,
		Name:   match.Credential.Username,
		Groups: append([]string(nil), match.Credential.Groups...),
	}
}
