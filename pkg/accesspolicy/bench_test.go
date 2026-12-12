package accesspolicy

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"strings"
	"testing"
	"time"

	cryptossh "golang.org/x/crypto/ssh"
	"k8s.io/client-go/tools/cache"
	sshv1 "xiaoshiai.cn/kube-ssh/apis/ssh/v1"
	"xiaoshiai.cn/kube-ssh/pkg/authz"
	"xiaoshiai.cn/kube-ssh/pkg/target"
)

func BenchmarkParseUserLocator(b *testing.B) {
	for _, user := range []string{
		"default.notebook",
		"default.database.readonly",
		"default.notebook~notebook-0",
		"default.notebook~notebook-0.app",
	} {
		b.Run(user, func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				if _, ok := ParseUserLocator(user); !ok {
					b.Fatalf("ParseUserLocator(%q) = false", user)
				}
			}
		})
	}
}

func BenchmarkLocateAccess(b *testing.B) {
	exact := accessFixture("default", "database.readonly", "alice", sshv1.AccessCredential{Passwords: []string{"token"}}, time.Unix(10, 0))
	prefix := accessFixture("default", "database", "alice", sshv1.AccessCredential{Passwords: []string{"token"}}, time.Unix(10, 0))
	for _, benchmark := range []struct {
		name  string
		store *MemoryStore
		user  string
	}{
		{name: "exact", store: NewMemoryStore(exact, prefix), user: "default.database.readonly"},
		{name: "container-split", store: NewMemoryStore(prefix), user: "default.database.readonly"},
	} {
		b.Run(benchmark.name, func(b *testing.B) {
			locator, ok := ParseUserLocator(benchmark.user)
			if !ok {
				b.Fatal("ParseUserLocator() = false")
			}
			ctx := context.Background()
			b.ReportAllocs()
			for b.Loop() {
				if _, _, found, err := locateAccess(ctx, benchmark.store, locator); err != nil || !found {
					b.Fatalf("locateAccess() = (%v, %v)", found, err)
				}
			}
		})
	}
}

func BenchmarkMatchPassword(b *testing.B) {
	access := accessFixture("default", "notebook", "alice",
		sshv1.AccessCredential{Passwords: []string{"first", "second", "third"}}, time.Unix(10, 0))
	policy := benchmarkPolicyCache(b, access)
	ctx := context.Background()
	b.ReportAllocs()
	for b.Loop() {
		if _, err := policy.MatchPassword(ctx, "default.notebook", "third"); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkMatchPublicKey(b *testing.B) {
	publicKey, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		b.Fatal(err)
	}
	sshKey, err := cryptossh.NewPublicKey(publicKey)
	if err != nil {
		b.Fatal(err)
	}
	access := accessFixture("default", "notebook", "alice",
		sshv1.AccessCredential{PublicKeys: []string{strings.TrimSpace(string(cryptossh.MarshalAuthorizedKey(sshKey)))}}, time.Unix(10, 0))
	policy := benchmarkPolicyCache(b, access)
	ctx := context.Background()
	b.ReportAllocs()
	for b.Loop() {
		if _, err := policy.MatchPublicKey(ctx, "default.notebook", sshKey); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkAuthorizeAccessCredential(b *testing.B) {
	access := accessFixture("default", "notebook", "alice",
		sshv1.AccessCredential{Passwords: []string{"token"}}, time.Unix(10, 0))
	authorizer := NewAuthorizer(NewMemoryStore(access), AuthorizerOptions{
		Defaults: CapabilityDefaults{Allow: []sshv1.Capability{sshv1.CapabilityExec}},
	})
	request := authz.Request{
		Access:           &target.Access{Namespace: access.Namespace, Name: access.Name},
		AccessCredential: access.Spec.Credentials[0].Username,
		Attributes: authz.Attributes{
			Action:    string(authz.CapabilityExec),
			Resources: []authz.AttributeResource{{Resource: "containers", Name: "app"}},
		},
	}
	b.ReportAllocs()
	for b.Loop() {
		if decision, _, err := authorizer.Authorize(context.Background(), request); err != nil || decision != authz.DecisionAllow {
			b.Fatalf("Authorize() = (%q, %v)", decision, err)
		}
	}
}

func BenchmarkAuthorizeNonAccessIdentity(b *testing.B) {
	access := accessFixture("default", "notebook", "alice",
		sshv1.AccessCredential{Passwords: []string{"token"}}, time.Unix(10, 0))
	authorizer := NewAuthorizer(NewMemoryStore(access), AuthorizerOptions{})
	request := authz.Request{
		Access: &target.Access{Namespace: access.Namespace, Name: access.Name},
		Attributes: authz.Attributes{
			Action:    string(authz.CapabilityExec),
			Resources: []authz.AttributeResource{{Resource: "containers", Name: "app"}},
		},
	}
	b.ReportAllocs()
	for b.Loop() {
		if decision, _, err := authorizer.Authorize(context.Background(), request); err != nil || decision != authz.DecisionNoOpinion {
			b.Fatalf("Authorize() = (%q, %v)", decision, err)
		}
	}
}

func benchmarkPolicyCache(b *testing.B, accesses ...*sshv1.Access) *PolicyCache {
	b.Helper()
	accessIndexer := cache.NewIndexer(cache.MetaNamespaceKeyFunc, nil)
	for _, access := range accesses {
		if err := accessIndexer.Add(access); err != nil {
			b.Fatal(err)
		}
	}
	return NewPolicyCache(accessIndexer, cache.NewIndexer(cache.MetaNamespaceKeyFunc, nil), PolicyCacheOptions{})
}
