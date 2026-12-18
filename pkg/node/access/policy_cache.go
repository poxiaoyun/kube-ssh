// Package nodeaccess implements cluster-scoped NodeAccess policy caching,
// authentication, authorization, resolution, and status reporting.
package nodeaccess

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"

	cryptossh "golang.org/x/crypto/ssh"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/client-go/tools/cache"
	sshv1 "xiaoshiai.cn/kube-ssh/apis/ssh/v1"
	"xiaoshiai.cn/kube-ssh/pkg/authn"
	nodetarget "xiaoshiai.cn/kube-ssh/pkg/node/target"
)

// ErrNodeAccessNotFound indicates that no matching NodeAccess exists for this gateway.
var ErrNodeAccessNotFound = errors.New("node access not found")

// Getter reads one cluster-scoped NodeAccess by name.
type Getter interface {
	// Get returns a copy of the named NodeAccess or ErrNodeAccessNotFound.
	Get(ctx context.Context, name string) (*sshv1.NodeAccess, error)
}

// CredentialMatch identifies the NodeAccess and credential entry that matched
// an inbound SSH credential.
type CredentialMatch struct {
	// NodeAccess is the matched cluster-scoped NodeAccess policy.
	NodeAccess *sshv1.NodeAccess
	// Credential is the matched credential entry inside NodeAccess.
	Credential sshv1.NodeAccessCredential
}

// PolicyCache caches cluster-scoped NodeAccess objects and referenced Secrets.
type PolicyCache struct {
	nodeAccessIndexer cache.Indexer
	secretIndexer     cache.Indexer
	gatewayClassName  string
}

// NewPolicyCache constructs a NodeAccess PolicyCache backed by informers.
func NewPolicyCache(nodeAccessIndexer, secretIndexer cache.Indexer, gatewayClassName string) *PolicyCache {
	return &PolicyCache{
		nodeAccessIndexer: nodeAccessIndexer,
		secretIndexer:     secretIndexer,
		gatewayClassName:  gatewayClassName,
	}
}

// Get returns a deep copy of the named NodeAccess if owned by this gateway.
func (c *PolicyCache) Get(_ context.Context, name string) (*sshv1.NodeAccess, error) {
	obj, exists, err := c.nodeAccessIndexer.GetByKey(name)
	if err != nil {
		return nil, err
	}
	if !exists {
		return nil, fmt.Errorf("%w: %s", ErrNodeAccessNotFound, name)
	}
	na, ok := obj.(*sshv1.NodeAccess)
	if !ok {
		return nil, fmt.Errorf("node access cache object %q has unexpected type %T", name, obj)
	}
	if !c.accept(na) {
		return nil, fmt.Errorf("%w: %s", ErrNodeAccessNotFound, name)
	}
	return na.DeepCopy(), nil
}

// List returns all NodeAccess objects owned by this gateway, sorted by name.
func (c *PolicyCache) List(_ context.Context) ([]*sshv1.NodeAccess, error) {
	objects := c.nodeAccessIndexer.List()
	result := make([]*sshv1.NodeAccess, 0, len(objects))
	for _, obj := range objects {
		na, ok := obj.(*sshv1.NodeAccess)
		if !ok {
			return nil, fmt.Errorf("node access cache object has unexpected type %T", obj)
		}
		if !c.accept(na) {
			continue
		}
		result = append(result, na.DeepCopy())
	}
	slices.SortFunc(result, func(a, b *sshv1.NodeAccess) int {
		return strings.Compare(a.Name, b.Name)
	})
	return result, nil
}

func (c *PolicyCache) accept(na *sshv1.NodeAccess) bool {
	if na == nil {
		return false
	}
	className := ""
	if na.Spec.GatewayClassName != nil {
		className = *na.Spec.GatewayClassName
	}
	return className == c.gatewayClassName
}

// MatchNode reports whether node satisfies na's nodeSelector and nodeNames
// allowlists. When both are configured, node must satisfy both (intersection).
func MatchNode(na *sshv1.NodeAccess, node *corev1.Node) bool {
	if na == nil || node == nil {
		return false
	}
	if len(na.Spec.NodeSelector) == 0 && len(na.Spec.NodeNames) == 0 {
		return false
	}
	if len(na.Spec.NodeNames) > 0 && !slices.Contains(na.Spec.NodeNames, node.Name) {
		return false
	}
	for k, v := range na.Spec.NodeSelector {
		if node.Labels[k] != v {
			return false
		}
	}
	return true
}

// Validate checks a NodeAccess's selector/names, credentials, and Secret references.
func (c *PolicyCache) Validate(na *sshv1.NodeAccess) error {
	if na == nil {
		return errors.New("node access is nil")
	}
	if len(na.Spec.NodeSelector) == 0 && len(na.Spec.NodeNames) == 0 {
		return errors.New("at least one of nodeSelector or nodeNames is required")
	}
	entries, err := c.resolveCredentialEntries(na)
	if err != nil {
		return err
	}
	return authn.ValidateCredentialEntries("node access "+na.Name, entries)
}

// MatchPassword matches a password token against the NodeAccess named in sshUser.
func (c *PolicyCache) MatchPassword(ctx context.Context, sshUser, token string) (*CredentialMatch, error) {
	na, entries, err := c.locateEntries(ctx, sshUser)
	if err != nil {
		return nil, err
	}
	idx, err := authn.MatchCredentialPassword("node access "+na.Name, entries, token)
	if err != nil {
		return nil, err
	}
	return &CredentialMatch{NodeAccess: na, Credential: na.Spec.Credentials[idx]}, nil
}

// MatchPublicKey matches a public key against the NodeAccess named in sshUser.
func (c *PolicyCache) MatchPublicKey(ctx context.Context, sshUser string, pubkey cryptossh.PublicKey) (*CredentialMatch, error) {
	na, entries, err := c.locateEntries(ctx, sshUser)
	if err != nil {
		return nil, err
	}
	idx, err := authn.MatchCredentialPublicKey("node access "+na.Name, entries, pubkey)
	if err != nil {
		return nil, err
	}
	return &CredentialMatch{NodeAccess: na, Credential: na.Spec.Credentials[idx]}, nil
}

func (c *PolicyCache) locateEntries(ctx context.Context, sshUser string) (*sshv1.NodeAccess, []authn.CredentialEntry, error) {
	loc, ok, err := nodetarget.ParseLocator(sshUser)
	if err != nil || !ok || loc.AccessName == "" {
		return nil, nil, authn.ErrNotProvided
	}
	na, err := c.Get(ctx, loc.AccessName)
	if err != nil {
		if errors.Is(err, ErrNodeAccessNotFound) {
			return nil, nil, authn.ErrNotProvided
		}
		return nil, nil, err
	}
	entries, err := c.resolveCredentialEntries(na)
	if err != nil {
		return nil, nil, err
	}
	return na, entries, nil
}

func (c *PolicyCache) resolveCredentialEntries(na *sshv1.NodeAccess) ([]authn.CredentialEntry, error) {
	entries := make([]authn.CredentialEntry, 0, len(na.Spec.Credentials))
	for _, cred := range na.Spec.Credentials {
		passwords := append([]string(nil), cred.Passwords...)
		for _, ref := range cred.PasswordsFrom {
			raw, err := c.readSecretKey(ref)
			if err != nil {
				return nil, fmt.Errorf("credential %q passwords: %w", cred.Username, err)
			}
			for line := range strings.SplitSeq(string(raw), "\n") {
				if trimmed := strings.TrimSpace(line); trimmed != "" {
					passwords = append(passwords, trimmed)
				}
			}
		}
		publicKeys := append([]string(nil), cred.PublicKeys...)
		for _, ref := range cred.PublicKeysFrom {
			raw, err := c.readSecretKey(ref)
			if err != nil {
				return nil, fmt.Errorf("credential %q publicKeys: %w", cred.Username, err)
			}
			for line := range strings.SplitSeq(string(raw), "\n") {
				if trimmed := strings.TrimSpace(line); trimmed != "" {
					publicKeys = append(publicKeys, trimmed)
				}
			}
		}
		entries = append(entries, authn.CredentialEntry{
			Username:   cred.Username,
			Passwords:  passwords,
			PublicKeys: publicKeys,
		})
	}
	return entries, nil
}

func (c *PolicyCache) readSecretKey(ref sshv1.SecretKeyRef) ([]byte, error) {
	key := ref.Namespace + "/" + ref.Name
	obj, exists, err := c.secretIndexer.GetByKey(key)
	if err != nil {
		return nil, err
	}
	if !exists {
		return nil, fmt.Errorf("secret %s not found", key)
	}
	secret, ok := obj.(*corev1.Secret)
	if !ok {
		return nil, fmt.Errorf("secret cache object %s has unexpected type %T", key, obj)
	}
	value, ok := secret.Data[ref.Key]
	if !ok {
		return nil, fmt.Errorf("secret %s missing key %q", key, ref.Key)
	}
	return value, nil
}
