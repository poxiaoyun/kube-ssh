package v1

import metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

// NodeAccess declares cluster-scoped SSH access policy for Kubernetes Nodes.
//
// Unlike Access (which is workload-local inside a namespace), NodeAccess is
// cluster-scoped because Node SSH grants host-namespace access. A NodeAccess
// defines which Nodes are permitted (via nodeSelector and/or nodeNames),
// optional local credentials, capability policies, and session limits. Callers
// connect using "node+<nodeAccess>~<nodeName>" and always name one explicit
// Node; NodeAccess never performs random Node selection.
//
// +k8s:deepcopy-gen:interfaces=k8s.io/apimachinery/pkg/runtime.Object
// +genclient
// +genclient:nonNamespaced
// +resourceName=nodeaccesses
// +kubebuilder:object:root=true
// +kubebuilder:subresource:status
// +kubebuilder:resource:scope=Cluster,shortName=nacc
// +kubebuilder:printcolumn:name="Valid",type=string,JSONPath=".status.conditions[?(@.type=='Valid')].status"
// +kubebuilder:printcolumn:name="Ready",type=string,JSONPath=".status.conditions[?(@.type=='Ready')].status"
// +kubebuilder:printcolumn:name="Nodes",type=integer,JSONPath=".status.matchedNodes"
type NodeAccess struct {
	metav1.TypeMeta   `json:",inline"`
	metav1.ObjectMeta `json:"metadata,omitempty"`

	Spec   NodeAccessSpec   `json:"spec,omitempty"`
	Status NodeAccessStatus `json:"status,omitempty"`
}

// NodeAccessSpec is the desired cluster-scoped Node SSH access surface.
//
// +kubebuilder:validation:XValidation:rule="(has(self.nodeSelector) && size(self.nodeSelector) > 0) || (has(self.nodeNames) && size(self.nodeNames) > 0)",message="at least one of nodeSelector or nodeNames is required"
type NodeAccessSpec struct {
	// GatewayClassName selects the kube-ssh gateway class that owns this
	// NodeAccess. Omitted selects the default (classless) gateway.
	//
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=253
	// +kubebuilder:validation:Pattern=`^[a-z0-9]([-a-z0-9]*[a-z0-9])?(\.[a-z0-9]([-a-z0-9]*[a-z0-9])?)*$`
	GatewayClassName *string `json:"gatewayClassName,omitempty"`

	// NodeSelector restricts accessible Nodes to those whose labels match every
	// key/value pair. When combined with NodeNames, a Node must match both.
	//
	// +mapType=atomic
	// +kubebuilder:validation:MinProperties=1
	NodeSelector map[string]string `json:"nodeSelector,omitempty"`

	// NodeNames restricts accessible Nodes to the listed Kubernetes Node names.
	// When combined with NodeSelector, a Node must match both.
	//
	// +listType=set
	// +kubebuilder:validation:MinItems=1
	NodeNames []string `json:"nodeNames,omitempty"`

	// Session defines defaults and limits used for shell and exec sessions.
	Session *SessionPolicy `json:"session,omitempty"`

	// Credentials are accepted local authentication material for this
	// NodeAccess. When omitted, gateway-level identity providers authenticate
	// callers and Kubernetes SAR or an authorization webhook decides access.
	//
	// +listType=map
	// +listMapKey=username
	Credentials []NodeAccessCredential `json:"credentials,omitempty"`
}

// NodeAccessCredential is one accepted credential rule for a NodeAccess.
type NodeAccessCredential struct {
	// Username is the local username produced by this credential and the stable
	// identifier for this credential entry.
	//
	// +kubebuilder:validation:MinLength=1
	Username string `json:"username"`

	// UID is an optional stable external or human-readable identifier for the
	// local user.
	UID string `json:"uid,omitempty"`

	// Groups are local kube-ssh groups attached to this user.
	//
	// +listType=set
	Groups []string `json:"groups,omitempty"`

	// Extra carries provider-specific identity attributes.
	//
	// +mapType=atomic
	Extra map[string][]string `json:"extra,omitempty"`

	// Passwords are opaque tokens submitted through the SSH password method.
	//
	// +listType=set
	Passwords []string `json:"passwords,omitempty"`

	// PasswordsFrom references Secret keys containing password-token values.
	//
	// +listType=atomic
	PasswordsFrom []SecretKeyRef `json:"passwordsFrom,omitempty"`

	// PublicKeys are OpenSSH authorized_keys lines accepted as possession proof.
	//
	// +listType=set
	PublicKeys []string `json:"publicKeys,omitempty"`

	// PublicKeysFrom references Secret keys containing OpenSSH authorized_keys
	// lines.
	//
	// +listType=atomic
	PublicKeysFrom []SecretKeyRef `json:"publicKeysFrom,omitempty"`

	// Capabilities limits what this credential can do on matched Nodes.
	Capabilities CapabilityPolicy `json:"capabilities,omitempty"`
}

// SecretKeyRef references one key in a namespaced Kubernetes Secret from a
// cluster-scoped resource such as NodeAccess.
type SecretKeyRef struct {
	// Namespace is the namespace containing the referenced Secret.
	//
	// +kubebuilder:validation:MinLength=1
	Namespace string `json:"namespace"`

	// Name is the referenced Secret name.
	//
	// +kubebuilder:validation:MinLength=1
	Name string `json:"name"`

	// Key is the key within the referenced Secret.
	//
	// +kubebuilder:validation:MinLength=1
	Key string `json:"key"`
}

// NodeAccessStatus is observed state for a NodeAccess.
type NodeAccessStatus struct {
	// ObservedGeneration is the latest metadata.generation processed by the
	// gateway status controller.
	ObservedGeneration int64 `json:"observedGeneration,omitempty"`

	// MatchedNodes is the number of Ready Nodes currently permitted by this
	// NodeAccess.
	MatchedNodes int32 `json:"matchedNodes,omitempty"`

	// Endpoints are gateway-advertised SSH connection targets for this
	// NodeAccess.
	//
	// +listType=map
	// +listMapKey=address
	Endpoints []AccessStatusEndpoint `json:"endpoints,omitempty"`

	// Conditions describe validation and readiness of this NodeAccess.
	Conditions []metav1.Condition `json:"conditions,omitempty"`
}

// NodeAccessList contains a list of NodeAccess objects.
//
// +k8s:deepcopy-gen:interfaces=k8s.io/apimachinery/pkg/runtime.Object
// +kubebuilder:object:root=true
type NodeAccessList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitempty"`

	Items []NodeAccess `json:"items"`
}
