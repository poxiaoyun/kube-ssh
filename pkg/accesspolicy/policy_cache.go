package accesspolicy

import (
	"context"
	"fmt"
	"strings"

	cryptossh "golang.org/x/crypto/ssh"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/client-go/tools/cache"
	sshv1 "xiaoshiai.cn/kube-ssh/apis/ssh/v1"
	"xiaoshiai.cn/kube-ssh/pkg/authn"
)

type PolicyCache struct {
	accessIndexer    cache.Indexer
	secretIndexer    cache.Indexer
	namespace        string
	gatewayClassName string
}

// PolicyCacheOptions configures Access credential and policy lookup.
type PolicyCacheOptions struct {
	Namespace        string `json:"namespace,omitempty"`
	GatewayClassName string `json:"gatewayClassName,omitempty"`
}

func NewPolicyCache(accessIndexer, secretIndexer cache.Indexer, options PolicyCacheOptions) *PolicyCache {
	return &PolicyCache{
		accessIndexer:    accessIndexer,
		secretIndexer:    secretIndexer,
		namespace:        options.Namespace,
		gatewayClassName: options.GatewayClassName,
	}
}

func (c *PolicyCache) Get(_ context.Context, namespace, name string) (*sshv1.Access, error) {
	if c == nil || c.accessIndexer == nil {
		return nil, fmt.Errorf("access policy cache requires an access indexer")
	}
	if c.namespace != "" && namespace != c.namespace {
		return nil, fmt.Errorf("%w: %s/%s", ErrAccessNotFound, namespace, name)
	}
	obj, exists, err := c.accessIndexer.GetByKey(accessKey(namespace, name))
	if err != nil {
		return nil, err
	}
	if !exists {
		return nil, fmt.Errorf("%w: %s/%s", ErrAccessNotFound, namespace, name)
	}
	access, ok := obj.(*sshv1.Access)
	if !ok {
		return nil, fmt.Errorf("access cache object %s/%s has unexpected type %T", namespace, name, obj)
	}
	if !c.acceptAccess(access) {
		return nil, fmt.Errorf("%w: %s/%s", ErrAccessNotFound, namespace, name)
	}
	return access.DeepCopy(), nil
}

func (c *PolicyCache) List(context.Context) ([]*sshv1.Access, error) {
	if c == nil || c.accessIndexer == nil {
		return nil, fmt.Errorf("access policy cache requires an access indexer")
	}
	objects := c.accessIndexer.List()
	accesses := make([]*sshv1.Access, 0, len(objects))
	for _, obj := range objects {
		access, ok := obj.(*sshv1.Access)
		if !ok {
			return nil, fmt.Errorf("access cache object has unexpected type %T", obj)
		}
		if !c.acceptAccess(access) {
			continue
		}
		accesses = append(accesses, access.DeepCopy())
	}
	sortAccesses(accesses)
	return accesses, nil
}

func (c *PolicyCache) MatchPassword(ctx context.Context, sshUser, token string) (*CredentialMatch, error) {
	if token == "" {
		return nil, authn.ErrNotProvided
	}
	access, entries, err := c.locateCredentialEntries(ctx, sshUser, true)
	if err != nil {
		return nil, err
	}
	idx, err := authn.MatchCredentialPassword("access "+access.Namespace+"/"+access.Name, entries, token)
	if err != nil {
		return nil, err
	}
	copied := access.DeepCopy()
	return &CredentialMatch{Access: copied, Credential: &copied.Spec.Credentials[idx]}, nil
}

func (c *PolicyCache) MatchPublicKey(ctx context.Context, sshUser string, pubkey cryptossh.PublicKey) (*CredentialMatch, error) {
	if pubkey == nil {
		return nil, authn.ErrNotProvided
	}
	access, entries, err := c.locateCredentialEntries(ctx, sshUser, false)
	if err != nil {
		return nil, err
	}
	idx, err := authn.MatchCredentialPublicKey("access "+access.Namespace+"/"+access.Name, entries, pubkey)
	if err != nil {
		return nil, err
	}
	copied := access.DeepCopy()
	return &CredentialMatch{Access: copied, Credential: &copied.Spec.Credentials[idx]}, nil
}

func (c *PolicyCache) locateCredentialEntries(ctx context.Context, sshUser string, loadPasswords bool) (*sshv1.Access, []authn.CredentialEntry, error) {
	locator, ok := ParseUserLocator(sshUser)
	if !ok {
		return nil, nil, authn.ErrNotProvided
	}
	access, _, provided, err := locateAccess(ctx, c, locator)
	if err != nil {
		return nil, nil, err
	}
	if !provided {
		return nil, nil, authn.ErrNotProvided
	}
	entries := make([]authn.CredentialEntry, 0, len(access.Spec.Credentials))
	for _, cred := range access.Spec.Credentials {
		entry := authn.CredentialEntry{Username: cred.Username}
		if loadPasswords {
			entry.Passwords = append([]string(nil), cred.Passwords...)
			for _, ref := range cred.PasswordsFrom {
				value, err := c.SecretValue(access.Namespace, ref)
				if err != nil {
					return nil, nil, err
				}
				entry.Passwords = append(entry.Passwords, splitSecretLines(string(value))...)
			}
		} else {
			entry.PublicKeys = append([]string(nil), cred.PublicKeys...)
			for _, ref := range cred.PublicKeysFrom {
				value, err := c.SecretValue(access.Namespace, ref)
				if err != nil {
					return nil, nil, err
				}
				entry.PublicKeys = append(entry.PublicKeys, splitSecretLines(string(value))...)
			}
		}
		entries = append(entries, entry)
	}
	return access, entries, nil
}

// SecretValue returns one same-namespace Secret key referenced by an Access.
func (c *PolicyCache) SecretValue(namespace string, ref sshv1.LocalSecretKeyRef) ([]byte, error) {
	if ref.Name == "" || ref.Key == "" {
		return nil, fmt.Errorf("incomplete secret reference in namespace %q", namespace)
	}
	if c == nil || c.secretIndexer == nil {
		return nil, fmt.Errorf("access policy cache requires a secret indexer")
	}
	obj, exists, err := c.secretIndexer.GetByKey(accessKey(namespace, ref.Name))
	if err != nil {
		return nil, err
	}
	if !exists {
		return nil, fmt.Errorf("secret %s/%s not found", namespace, ref.Name)
	}
	secret, ok := obj.(*corev1.Secret)
	if !ok {
		return nil, fmt.Errorf("secret cache object %s/%s has unexpected type %T", namespace, ref.Name, obj)
	}
	value, ok := secret.Data[ref.Key]
	if !ok {
		return nil, fmt.Errorf("secret %s/%s has no key %q", namespace, ref.Name, ref.Key)
	}
	return value, nil
}

func (c *PolicyCache) acceptAccess(access *sshv1.Access) bool {
	if c.namespace != "" && access.Namespace != c.namespace {
		return false
	}
	return gatewayClassName(access) == c.gatewayClassName
}

func gatewayClassName(access *sshv1.Access) string {
	if access == nil || access.Spec.GatewayClassName == nil {
		return ""
	}
	return *access.Spec.GatewayClassName
}

func keyFingerprint(line string) string {
	line = strings.TrimSpace(line)
	if line == "" {
		return ""
	}
	pubkey, _, _, _, err := cryptossh.ParseAuthorizedKey([]byte(line))
	if err != nil {
		return ""
	}
	return cryptossh.FingerprintSHA256(pubkey)
}

func splitSecretLines(value string) []string {
	lines := strings.Split(value, "\n")
	out := make([]string, 0, len(lines))
	for _, line := range lines {
		line = strings.TrimSpace(line)
		if line != "" {
			out = append(out, line)
		}
	}
	return out
}
