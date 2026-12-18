package accesspolicy

import (
	"context"
	"errors"
	"reflect"
	"testing"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	sshv1 "xiaoshiai.cn/kube-ssh/apis/ssh/v1"
)

func TestParseUserLocator(t *testing.T) {
	tests := []struct {
		user string
		want UserLocator
	}{
		{
			user: "default.notebook",
			want: UserLocator{Namespace: "default", Accesses: []AccessCandidate{{Name: "notebook"}}},
		},
		{
			user: "default.notebook.app",
			want: UserLocator{Namespace: "default", Accesses: []AccessCandidate{
				{Name: "notebook.app"},
				{Name: "notebook", Container: "app"},
			}},
		},
		{
			user: "default.notebook~notebook-0",
			want: UserLocator{
				Namespace: "default",
				Accesses:  []AccessCandidate{{Name: "notebook"}},
				Pod:       PodLocator{Exact: "notebook-0"},
			},
		},
		{
			user: "default.notebook~notebook-0.app",
			want: UserLocator{
				Namespace: "default",
				Accesses:  []AccessCandidate{{Name: "notebook"}},
				Pod:       PodLocator{Exact: "notebook-0.app", Pod: "notebook-0", Container: "app"},
			},
		},
		{
			user: "default.notebook~notebook.a.sidecar",
			want: UserLocator{
				Namespace: "default",
				Accesses:  []AccessCandidate{{Name: "notebook"}},
				Pod:       PodLocator{Exact: "notebook.a.sidecar", Pod: "notebook.a", Container: "sidecar"},
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.user, func(t *testing.T) {
			got, ok := ParseUserLocator(tt.user)
			if !ok {
				t.Fatal("ParseUserLocator() = false, want true")
			}
			if !reflect.DeepEqual(got, tt.want) {
				t.Fatalf("ParseUserLocator() = %#v, want %#v", got, tt.want)
			}
		})
	}

	for _, user := range []string{
		"",
		"default",
		".notebook",
		"default.",
		"default..notebook",
		"default.notebook.",
		"default.notebook..app",
		"default.notebook~",
		"default.notebook~pod~extra",
		"default.notebook~.app",
		"default.notebook~app.",
		"default.notebook~app..sidecar",
		"default.~pod",
		"foo+default.notebook",
		"node+worker.1",
	} {
		t.Run("invalid/"+user, func(t *testing.T) {
			if _, ok := ParseUserLocator(user); ok {
				t.Fatalf("ParseUserLocator(%q) = true, want false", user)
			}
		})
	}
}

func TestResolvePodLocator(t *testing.T) {
	pods := []corev1.Pod{
		{ObjectMeta: metav1.ObjectMeta{Name: "notebook-0"}},
		{ObjectMeta: metav1.ObjectMeta{Name: "notebook.a"}},
	}
	for _, tt := range []struct {
		suffix    string
		wantPod   string
		wantCont  string
		wantFound bool
	}{
		{suffix: "notebook-0", wantPod: "notebook-0", wantFound: true},
		{suffix: "notebook-0.app", wantPod: "notebook-0", wantCont: "app", wantFound: true},
		{suffix: "notebook.a", wantPod: "notebook.a", wantFound: true},
		{suffix: "notebook.a.sidecar", wantPod: "notebook.a", wantCont: "sidecar", wantFound: true},
		{suffix: "missing"},
	} {
		t.Run(tt.suffix, func(t *testing.T) {
			locator, ok := ParsePodLocator(tt.suffix)
			if !ok {
				t.Fatalf("ParsePodLocator(%q) = false, want true", tt.suffix)
			}
			pod, container, found := resolvePodLocator(pods, locator)
			if pod != tt.wantPod || container != tt.wantCont || found != tt.wantFound {
				t.Fatalf("resolvePodLocator(%q) = (%q, %q, %v), want (%q, %q, %v)", tt.suffix, pod, container, found, tt.wantPod, tt.wantCont, tt.wantFound)
			}
		})
	}

	for _, suffix := range []string{"", ".app", "app.", "app..sidecar"} {
		if _, ok := ParsePodLocator(suffix); ok {
			t.Errorf("ParsePodLocator(%q) = true, want false", suffix)
		}
	}
}

func TestLocateAccessPrefersCompleteAccessName(t *testing.T) {
	exact := &sshv1.Access{ObjectMeta: metav1.ObjectMeta{Namespace: "default", Name: "database.readonly"}}
	prefix := &sshv1.Access{ObjectMeta: metav1.ObjectMeta{Namespace: "default", Name: "database"}}

	locator, ok := ParseUserLocator("default.database.readonly")
	if !ok {
		t.Fatal("ParseUserLocator() = false, want true")
	}
	access, container, found, err := locateAccess(context.Background(), NewMemoryStore(exact, prefix), locator)
	if err != nil || !found {
		t.Fatalf("locateAccess() = (%v, %v, %v)", found, err, access)
	}
	if access.Name != "database.readonly" || container != "" {
		t.Fatalf("locateAccess() = %q/%q, want database.readonly with no container", access.Name, container)
	}

	access, container, found, err = locateAccess(context.Background(), NewMemoryStore(prefix), locator)
	if err != nil || !found {
		t.Fatalf("locateAccess() fallback = (%v, %v, %v)", found, err, access)
	}
	if access.Name != "database" || container != "readonly" {
		t.Fatalf("locateAccess() fallback = %q/%q, want database/readonly", access.Name, container)
	}

	if _, _, found, err := locateAccess(context.Background(), NewMemoryStore(), locator); err != nil || found {
		t.Fatalf("locateAccess() missing = (%v, %v), want (false, nil)", found, err)
	}
}

func TestLocateAccessReturnsStoreError(t *testing.T) {
	locator, ok := ParseUserLocator("default.notebook")
	if !ok {
		t.Fatal("ParseUserLocator() = false, want true")
	}
	wantErr := errors.New("store unavailable")
	if _, _, _, err := locateAccess(context.Background(), failingAccessGetter{err: wantErr}, locator); !errors.Is(err, wantErr) {
		t.Fatalf("locateAccess() error = %v, want %v", err, wantErr)
	}
}

type failingAccessGetter struct {
	err error
}

func (g failingAccessGetter) Get(context.Context, string, string) (*sshv1.Access, error) {
	return nil, g.err
}
