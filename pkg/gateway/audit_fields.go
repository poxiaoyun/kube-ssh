package gateway

import (
	"xiaoshiai.cn/kube-ssh/pkg/audit"
	"xiaoshiai.cn/kube-ssh/pkg/authn"
	"xiaoshiai.cn/kube-ssh/pkg/target"
)

func auditActor(info authn.AuthenticateInfo, fingerprint string) *audit.Actor {
	return &audit.Actor{
		ID:                   info.User.ID,
		Name:                 info.User.Name,
		Email:                info.User.Email,
		EmailVerified:        info.User.EmailVerified,
		Groups:               append([]string(nil), info.User.Groups...),
		AuthenticationMethod: string(info.Method),
		PublicKeyFingerprint: fingerprint,
	}
}

func auditTarget(tgt *target.Target) *audit.Target {
	if tgt == nil {
		return nil
	}
	result := &audit.Target{Kind: tgt.Kind, Path: tgt.String()}
	switch {
	case tgt.Pod != nil:
		result.Namespace = tgt.Pod.Namespace
		result.Name = tgt.Pod.Pod
		result.Container = tgt.Pod.Container
	case tgt.External != nil:
		if tgt.Access != nil {
			result.Namespace = tgt.Access.Namespace
		}
		result.Name = tgt.External.Endpoint
		result.Endpoint = tgt.External.Endpoint
	default:
		result.Namespace = tgt.Option("namespaces")
		result.Name = tgt.Option("pods")
		result.Container = tgt.Option("containers")
		result.Endpoint = tgt.Option("endpoints")
	}
	return result
}

func auditAccess(info authn.AuthenticateInfo, access *target.Access) *audit.AccessBinding {
	if access == nil || access.Namespace == "" || access.Name == "" {
		return nil
	}
	binding := &audit.AccessBinding{Namespace: access.Namespace, Name: access.Name}
	if info.AccessCredential != "" {
		binding.CredentialUsername = info.AccessCredential
		binding.CredentialType = credentialType(info.Method)
	}
	return binding
}

// credentialType reports the credential kind behind an authentication method.
func credentialType(method authn.Method) string {
	switch method {
	case authn.MethodAccessPassword:
		return "password"
	case authn.MethodAccessPublicKey:
		return "publickey"
	default:
		return string(method)
	}
}
