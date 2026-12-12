package podtarget

import (
	"fmt"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
)

// ResolveContainer resolves an explicitly requested or Kubernetes-default
// regular container and verifies that it exists in the Pod.
func ResolveContainer(pod *corev1.Pod, requested string) (string, string, error) {
	if pod == nil {
		return "", "", apierrors.NewBadRequest("pod is required")
	}
	defaultContainer := pod.Annotations["kubectl.kubernetes.io/default-container"]
	if defaultContainer == "" && len(pod.Spec.Containers) > 0 {
		defaultContainer = pod.Spec.Containers[0].Name
	}
	container := requested
	if container == "" {
		container = defaultContainer
	}
	if container == "" {
		return "", "", apierrors.NewBadRequest(fmt.Sprintf("pod %s/%s has no regular containers", pod.Namespace, pod.Name))
	}
	for i := range pod.Spec.Containers {
		if pod.Spec.Containers[i].Name == container {
			return container, defaultContainer, nil
		}
	}
	return "", "", apierrors.NewBadRequest(fmt.Sprintf("pod %s/%s has no regular container %q", pod.Namespace, pod.Name, container))
}

// ContainerAllowed reports whether a resolved container is permitted by a
// global container selection mode.
func ContainerAllowed(mode string, explicit bool, container, defaultContainer string) bool {
	switch mode {
	case "", "All":
		return true
	case "KubernetesDefault":
		return !explicit || container == defaultContainer
	case "None":
		return false
	default:
		return false
	}
}
