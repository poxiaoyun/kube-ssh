package accesspolicy

import (
	"context"
	"errors"
	"fmt"
	"strings"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	sshv1 "xiaoshiai.cn/kube-ssh/apis/ssh/v1"
	"xiaoshiai.cn/kube-ssh/pkg/podtarget"
	"xiaoshiai.cn/kube-ssh/pkg/target"
	"xiaoshiai.cn/kube-ssh/pkg/wildcard"
)

type Resolver struct {
	store    AccessGetter
	pods     PodLister
	selector *strategySelector
	policy   ContainerPolicy
}

type ContainerPolicy struct {
	DefaultMode string
	LimitMode   string
}

// ResolverOptions configures Access target resolution.
type ResolverOptions struct {
	Pods       PodLister
	Containers ContainerPolicy
}

// UserLocator is the parsed SSH username before any Access or Pod lookup.
//
// The no-~ form is ambiguous because an Access name may contain dots, so it
// carries Access-name candidates in priority order: the complete name first,
// then the last-dot container split. The ~ form fixes the Access name before
// the tilde and parses the suffix as a Pod/container locator.
type UserLocator struct {
	Namespace string
	// Accesses lists Access-name candidates in priority order.
	Accesses []AccessCandidate
	// Pod is the parsed explicit Pod suffix. Its Exact field is empty when the
	// username has no ~ suffix.
	Pod PodLocator
}

// AccessCandidate is one possible Access interpretation of the username after
// the namespace. The complete name is tried before a split candidate.
type AccessCandidate struct {
	// Name is the complete Access name candidate.
	Name string
	// Container is the container selected by the last-dot split, empty for the
	// complete-name candidate.
	Container string
}

// PodLocator is the parsed explicit Pod suffix. An exact Pod name wins over
// the last-dot Pod/container split because Pod names may contain dots.
type PodLocator struct {
	// Exact is the complete suffix, which may be an exact Pod name.
	Exact string
	// Pod and Container are the last-dot split candidate. Pod is empty when
	// the suffix has no usable split.
	Pod       string
	Container string
}

func NewResolver(store AccessGetter, options ResolverOptions) *Resolver {
	policy := options.Containers
	if policy.DefaultMode == "" {
		policy.DefaultMode = "KubernetesDefault"
	}
	if policy.LimitMode == "" {
		policy.LimitMode = "All"
	}
	return &Resolver{store: store, pods: options.Pods, selector: newStrategySelector(), policy: policy}
}

func (r *Resolver) Resolve(ctx context.Context, input target.ResolveInput) (*target.Target, error) {
	locator, ok := ParseUserLocator(input.SSHUser)
	if !ok {
		return nil, apierrors.NewBadRequest(fmt.Sprintf("target %q is not a valid Access locator", input.SSHUser))
	}
	access, container, provided, err := locateAccess(ctx, r.store, locator)
	if err != nil {
		return nil, err
	}
	if !provided {
		return nil, apierrors.NewBadRequest(fmt.Sprintf("target %q does not name an Access", input.SSHUser))
	}
	if access.Spec.Type == sshv1.AccessTypeExternal {
		if locator.Pod.Exact != "" || container != "" {
			return nil, apierrors.NewBadRequest(fmt.Sprintf("External Access %s/%s does not accept a Pod suffix", access.Namespace, access.Name))
		}
		selection, selected := r.selector.selectEndpoint(access, input)
		if !selected {
			return nil, apierrors.NewServiceUnavailable(fmt.Sprintf("access %s/%s has no external endpoints", access.Namespace, access.Name))
		}
		context.AfterFunc(ctx, selection.release)
		return target.NewExternal(access.Namespace, access.Name, selection.endpoint.Name, string(access.UID), access.Generation), nil
	}
	if !isPodAccess(access) {
		return nil, apierrors.NewBadRequest(fmt.Sprintf("access %s/%s has unsupported type %q", access.Namespace, access.Name, access.Spec.Type))
	}
	if r.pods == nil {
		return nil, fmt.Errorf("access resolver requires a pod lister")
	}
	pods, err := r.pods.List(ctx, access.Namespace, access.Spec.Selector)
	if err != nil {
		return nil, err
	}
	podName := ""
	requestedContainer := container
	if locator.Pod.Exact != "" {
		var found bool
		podName, requestedContainer, found = resolvePodLocator(pods, locator.Pod)
		if !found {
			return nil, apierrors.NewServiceUnavailable(fmt.Sprintf("pod %q is not available through access %s/%s", locator.Pod.Exact, access.Namespace, access.Name))
		}
	}
	var selection podSelection
	var selected bool
	if podName != "" {
		selection, selected = r.selector.selectPodByName(access, pods, podName)
	} else {
		selection, selected = r.selector.selectPod(access, pods, input)
	}
	if !selected {
		if podName != "" {
			return nil, apierrors.NewServiceUnavailable(fmt.Sprintf("pod %q is not available through access %s/%s", podName, access.Namespace, access.Name))
		}
		return nil, apierrors.NewServiceUnavailable(fmt.Sprintf("access %s/%s matched no available pods", access.Namespace, access.Name))
	}
	resolvedContainer, defaultContainer, err := podtarget.ResolveContainer(&selection.pod, requestedContainer)
	if err != nil {
		selection.release()
		return nil, err
	}
	accessAllowed := podtarget.ContainerAllowed(r.policy.DefaultMode, requestedContainer != "", resolvedContainer, defaultContainer)
	if len(access.Spec.Containers) > 0 {
		accessAllowed = containerAllowed(access.Spec.Containers, resolvedContainer)
	}
	if !accessAllowed || !podtarget.ContainerAllowed(r.policy.LimitMode, requestedContainer != "", resolvedContainer, defaultContainer) {
		selection.release()
		return nil, apierrors.NewForbidden(sshv1.Resource("accesses"), access.Name, fmt.Errorf("container %q is not allowed by access %s/%s", resolvedContainer, access.Namespace, access.Name))
	}
	tgt := podtarget.Bind(target.Access{Namespace: access.Namespace, Name: access.Name}, &selection.pod, resolvedContainer)
	context.AfterFunc(ctx, selection.release)
	return tgt, nil
}

// Locate resolves the SSH username locator to the Access that owns it. The
// gateway calls it before any credential is verified, so a locator that names
// no Access fails as a generic authentication failure.
func Locate(ctx context.Context, store AccessGetter, sshUser string) (target.Access, bool, error) {
	locator, ok := ParseUserLocator(sshUser)
	if !ok {
		return target.Access{}, false, nil
	}
	access, _, provided, err := locateAccess(ctx, store, locator)
	if err != nil || !provided {
		return target.Access{}, false, err
	}
	return target.Access{Namespace: access.Namespace, Name: access.Name}, true, nil
}

// ParseUserLocator parses the complete SSH username once.
//
// Grammar:
//
//	sshUser    = namespace "." remainder
//	remainder  = access-name "~" pod-suffix
//	           | access-name
//	           | access-name "." container
//	pod-suffix = pod-name
//	           | pod-name "." container
//
// Every name is a non-empty dot-separated path: no leading, trailing, or
// repeated dot. The parser does not apply Kubernetes label or length rules;
// the Access and Pod lookups reject names that are not valid objects.
//
// The no-~ form is ambiguous because Access names may contain dots. For
// "default.database.readonly" the complete remainder is the first Access-name
// candidate; the last dot also yields Access "database" plus container
// "readonly". locateAccess tries the complete name first, so an existing
// Access "database.readonly" wins over an Access "database".
//
// The ~ form fixes the Access name before the tilde. The suffix is a Pod name
// or "pod-name.container"; ParsePodLocator returns the complete Pod name
// first and the last-dot split second, and resolvePodLocator tries them in
// that order. Pod names may contain dots, so "~notebook.a.sidecar" prefers a
// Pod named "notebook.a.sidecar" over Pod "notebook.a" plus container
// "sidecar".
//
// Invalid structural forms (no dot, empty namespace or remainder, an empty or
// repeated tilde, empty dot-separated segments) return false.
func ParseUserLocator(sshUser string) (UserLocator, bool) {
	if strings.Contains(sshUser, "+") {
		return UserLocator{}, false
	}
	namespace, remainder, ok := strings.Cut(sshUser, ".")
	if !ok || !validNamePath(namespace) || !validNamePath(remainder) {
		return UserLocator{}, false
	}
	if name, suffix, explicit := strings.Cut(remainder, "~"); explicit {
		if strings.Contains(suffix, "~") || !validNamePath(name) || !validNamePath(suffix) {
			return UserLocator{}, false
		}
		pod, ok := ParsePodLocator(suffix)
		if !ok {
			return UserLocator{}, false
		}
		return UserLocator{
			Namespace: namespace,
			Accesses:  []AccessCandidate{{Name: name}},
			Pod:       pod,
		}, true
	}
	locator := UserLocator{
		Namespace: namespace,
		Accesses:  []AccessCandidate{{Name: remainder}},
	}
	idx := strings.LastIndexByte(remainder, '.')
	if idx > 0 && idx < len(remainder)-1 {
		locator.Accesses = append(locator.Accesses, AccessCandidate{
			Name:      remainder[:idx],
			Container: remainder[idx+1:],
		})
	}
	return locator, true
}

// ParsePodLocator parses the explicit Pod suffix in one pass. An exact Pod
// name always wins; the last dot is the fallback Pod/container boundary.
func ParsePodLocator(suffix string) (PodLocator, bool) {
	if !validNamePath(suffix) {
		return PodLocator{}, false
	}
	locator := PodLocator{Exact: suffix}
	if idx := strings.LastIndexByte(suffix, '.'); idx > 0 && idx < len(suffix)-1 {
		locator.Pod = suffix[:idx]
		locator.Container = suffix[idx+1:]
	}
	return locator, true
}

// validNamePath reports whether value is a dot-separated sequence of non-empty
// segments. Kubernetes label and length rules remain the lookup's concern.
func validNamePath(value string) bool {
	return value != "" && !strings.HasPrefix(value, ".") && !strings.HasSuffix(value, ".") && !strings.Contains(value, "..")
}

// locateAccess tries the parsed Access-name candidates in order. The complete
// name wins over the last-dot container split.
func locateAccess(ctx context.Context, store AccessGetter, locator UserLocator) (*sshv1.Access, string, bool, error) {
	for _, candidate := range locator.Accesses {
		access, err := store.Get(ctx, locator.Namespace, candidate.Name)
		if err != nil {
			if errors.Is(err, ErrAccessNotFound) {
				continue
			}
			return nil, "", false, err
		}
		return access, candidate.Container, true, nil
	}
	return nil, "", false, nil
}

// resolvePodLocator resolves the parsed Pod suffix against active Pods already
// selected by the Access.
func resolvePodLocator(pods []corev1.Pod, locator PodLocator) (string, string, bool) {
	active := activePods(pods)
	if locator.Exact != "" {
		for i := range active {
			if active[i].Name == locator.Exact {
				return locator.Exact, "", true
			}
		}
	}
	if locator.Pod == "" {
		return "", "", false
	}
	for i := range active {
		if active[i].Name == locator.Pod {
			return locator.Pod, locator.Container, true
		}
	}
	return "", "", false
}

func containerAllowed(allow []string, container string) bool {
	return len(allow) == 0 || wildcard.MatchAny(allow, container)
}

func GetExtra(extra map[string][]string, key string) string {
	values := extra[key]
	if len(values) == 0 {
		return ""
	}
	return values[0]
}
