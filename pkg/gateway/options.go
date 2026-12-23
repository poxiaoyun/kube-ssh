package gateway

import (
	"time"

	"xiaoshiai.cn/kube-ssh/pkg/authn"
	"xiaoshiai.cn/kube-ssh/pkg/extension"
	"xiaoshiai.cn/kube-ssh/pkg/node/client"
	"xiaoshiai.cn/kube-ssh/pkg/podssh"
	"xiaoshiai.cn/kube-ssh/pkg/sshproxy"
	webhookclient "xiaoshiai.cn/kube-ssh/pkg/webhook"
)

const (
	// PodSSHTransportAPIServer uses Kubernetes pods/exec and pods/portforward.
	PodSSHTransportAPIServer = "apiserver"
	// PodSSHTransportCRI uses the node-local CRI data plane.
	PodSSHTransportCRI = "cri"
)

// Options configures the kube-ssh gateway.
type Options struct {
	ListenAddress      string                `json:"listenAddress,omitempty"`
	GatewayClassName   string                `json:"gatewayClassName,omitempty"`
	AdvertiseAddresses []string              `json:"advertiseAddresses,omitempty"`
	HostKeyFile        string                `json:"hostKeyFile,omitempty"`
	Kubeconfig         string                `json:"kubeconfig,omitempty"`
	PodSSH             PodSSHOptions         `json:"podSSH,omitempty"`
	NodeSSH            NodeSSHOptions        `json:"nodeSSH,omitempty"`
	Node               NodeTransportOptions  `json:"node,omitempty"`
	Helper             HelperOptions         `json:"helper,omitempty"`
	AccessPolicy       AccessPolicyOptions   `json:"accessPolicy,omitempty"`
	Policy             PolicyOptions         `json:"policy,omitempty"`
	Metrics            MetricsOptions        `json:"metrics,omitempty"`
	Audit              AuditOptions          `json:"audit,omitempty"`
	Authentication     AuthenticationOptions `json:"authentication,omitempty"`
	Authorization      AuthorizationOptions  `json:"authorization,omitempty"`
	SSHProxy           SSHProxyOptions       `json:"sshProxy,omitempty"`
	Extension          ExtensionOptions      `json:"extension,omitempty"`
}

// SSHProxyOptions configures outbound SSH transport establishment.
type SSHProxyOptions struct {
	ConnectTimeout time.Duration `json:"connectTimeout,omitempty"`
}

// ExtensionOptions configures container-side SSH extensions for Pod targets.
type ExtensionOptions struct {
	// ExtensionRoots lists container extension roots in search order. An empty
	// list uses the helper defaults.
	ExtensionRoots []string `json:"extensionRoots,omitempty"`
	// EnvOverrides lists environment names an extension may inject into a
	// later shell or exec in the same SSH session.
	EnvOverrides []string `json:"envOverrides,omitempty"`
	// MaxOutboundStreams bounds concurrently active extension-initiated
	// channels on one SSH connection.
	MaxOutboundStreams int `json:"maxOutboundStreams,omitempty"`
	// ListenerStopTimeout bounds the wait for a stop acknowledgement.
	// Nonpositive values use the default.
	ListenerStopTimeout time.Duration `json:"listenerStopTimeout,omitempty"`
	// GracePeriod is the interval between SIGTERM and SIGKILL for an extension
	// process group.
	GracePeriod time.Duration `json:"gracePeriod,omitempty"`
}

// PodSSHOptions selects the transport used by Pod SSH.
type PodSSHOptions struct {
	Transport string `json:"transport,omitempty"`
}

// NodeSSHOptions controls SSH access to Kubernetes Nodes.
type NodeSSHOptions struct {
	// Enabled turns on node+<nodeName> and node+<nodeAccess>~<nodeName> routing.
	Enabled bool `json:"enabled,omitempty"`
}

// NodeTransportOptions configures the shared gateway-to-node transport used by
// Pod CRI transport and Node SSH.
type NodeTransportOptions struct {
	// Port is the node data-plane HTTPS streaming port.
	Port int `json:"port,omitempty"`
	// ServerName is the TLS server name verified against kube-ssh-node certificates.
	ServerName string `json:"serverName,omitempty"`
	// CAFile is the PEM CA bundle verifying kube-ssh-node certificates.
	CAFile string `json:"caFile,omitempty"`
	// Auth configures gateway-to-node request authentication.
	Auth nodeclient.AuthOptions `json:"auth,omitempty"`
}

// PolicyOptions holds policy defaults and the upper limits they may reach.
type PolicyOptions struct {
	Defaults PolicyRuleOptions `json:"defaults,omitempty"`
	Limits   PolicyRuleOptions `json:"limits,omitempty"`
}

// PolicyRuleOptions describes one layer of Pod SSH policy.
type PolicyRuleOptions struct {
	ContainerMode            string        `json:"containerMode,omitempty"`
	Capabilities             []string      `json:"capabilities,omitempty"`
	EnvAllowlist             []string      `json:"envAllowlist,omitempty"`
	LocalForwardDestinations []string      `json:"localForwardDestinations,omitempty"`
	RemoteForwardBinds       []string      `json:"remoteForwardBinds,omitempty"`
	DefaultShell             string        `json:"defaultShell,omitempty"`
	Shells                   []string      `json:"shells,omitempty"`
	IdleTimeout              time.Duration `json:"idleTimeout,omitempty"`
	MaxDuration              time.Duration `json:"maxDuration,omitempty"`
}

// AccessPolicyOptions configures the Access CRD watch. Access is the gateway's
// only target source, so these options are always in effect.
type AccessPolicyOptions struct {
	Namespace string `json:"namespace,omitempty"`
}

// AuthenticationOptions configures inbound SSH credential providers.
type AuthenticationOptions struct {
	// Methods limits advertised SSH authentication methods. Nil enables all supported methods.
	Methods        []string                   `json:"methods,omitempty"`
	Anonymous      bool                       `json:"anonymous,omitempty"`
	AuthorizedKeys []authn.AuthorizedKeyEntry `json:"authorizedKeys,omitempty"`
	Passwords      []authn.PasswordEntry      `json:"passwords,omitempty"`
	Webhook        webhookclient.Options      `json:"webhook,omitempty"`
}

// AuthorizationOptions configures operation authorization.
type AuthorizationOptions struct {
	AllowAll      bool                  `json:"allowAll,omitempty"`
	KubernetesSAR bool                  `json:"kubernetesSAR,omitempty"`
	Webhook       webhookclient.Options `json:"webhook,omitempty"`
}

// HelperOptions configures the helper binary injected into target containers.
type HelperOptions struct {
	Path      string `json:"path,omitempty"`
	RemoteDir string `json:"remoteDir,omitempty"`
}

// MetricsOptions configures the metrics and health HTTP server.
type MetricsOptions struct {
	ListenAddress string `json:"listenAddress,omitempty"`
	Path          string `json:"path,omitempty"`
}

// AuditOptions configures audit event buffering.
type AuditOptions struct {
	QueueSize    int           `json:"queueSize,omitempty"`
	FlushTimeout time.Duration `json:"flushTimeout,omitempty"`
}

// NewDefaultOptions returns the gateway's built-in configuration defaults.
func NewDefaultOptions() *Options {
	return &Options{
		ListenAddress: ":2222",
		PodSSH: PodSSHOptions{
			Transport: PodSSHTransportAPIServer,
		},
		Node: NodeTransportOptions{
			Port:       nodeclient.DefaultNodeStreamPort,
			ServerName: "kube-ssh-node.kube-ssh.svc",
			Auth: nodeclient.AuthOptions{
				Mode: nodeclient.AuthModeKubernetes,
			},
		},
		Helper:  HelperOptions{Path: "/usr/local/bin/kube-ssh-helper", RemoteDir: "/tmp"},
		Metrics: MetricsOptions{Path: "/metrics"},
		Audit:   AuditOptions{QueueSize: 4096, FlushTimeout: 5 * time.Second},
		SSHProxy: SSHProxyOptions{
			ConnectTimeout: sshproxy.DefaultConnectTimeout,
		},
		Authentication: AuthenticationOptions{
			Methods: []string{"publickey", "password"},
			Webhook: webhookclient.Options{Timeout: webhookclient.DefaultTimeout},
		},
		Extension: ExtensionOptions{
			ExtensionRoots:      extension.DefaultExtensionRoots(),
			EnvOverrides:        []string{"DISPLAY", "XAUTHORITY"},
			MaxOutboundStreams:  64,
			ListenerStopTimeout: podssh.DefaultListenerStopTimeout,
			GracePeriod:         5 * time.Second,
		},
		Authorization: AuthorizationOptions{
			AllowAll: true,
			Webhook:  webhookclient.Options{Timeout: webhookclient.DefaultTimeout},
		},
		Policy: PolicyOptions{
			Defaults: PolicyRuleOptions{
				ContainerMode:            "KubernetesDefault",
				Capabilities:             []string{"shell", "exec", "scp", "sftp", "local_forward", "remote_forward", "agent_forward", "x11_forward"},
				EnvAllowlist:             []string{"*"},
				LocalForwardDestinations: []string{"*"},
				RemoteForwardBinds:       []string{"*"},
				DefaultShell:             "/bin/sh",
			},
			Limits: PolicyRuleOptions{
				ContainerMode:            "All",
				Capabilities:             []string{"*"},
				EnvAllowlist:             []string{"*"},
				LocalForwardDestinations: []string{"*"},
				RemoteForwardBinds:       []string{"*"},
				Shells:                   []string{"*"},
			},
		},
	}
}
