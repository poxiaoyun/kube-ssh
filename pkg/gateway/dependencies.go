package gateway

import (
	"context"
	"fmt"
	"net"
	"slices"
	"strconv"
	"strings"
	"time"

	"golang.org/x/sync/errgroup"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/util/validation"
	kubeinformers "k8s.io/client-go/informers"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"
	sshv1 "xiaoshiai.cn/kube-ssh/apis/ssh/v1"
	"xiaoshiai.cn/kube-ssh/pkg/accesspolicy"
	"xiaoshiai.cn/kube-ssh/pkg/audit"
	"xiaoshiai.cn/kube-ssh/pkg/authn"
	"xiaoshiai.cn/kube-ssh/pkg/authz"
	"xiaoshiai.cn/kube-ssh/pkg/backend"
	"xiaoshiai.cn/kube-ssh/pkg/backend/apiserver"
	"xiaoshiai.cn/kube-ssh/pkg/backend/cri"
	"xiaoshiai.cn/kube-ssh/pkg/backend/nodehost"
	generatedclient "xiaoshiai.cn/kube-ssh/pkg/generated/clientset/versioned"
	generatedinformers "xiaoshiai.cn/kube-ssh/pkg/generated/informers/externalversions"
	"xiaoshiai.cn/kube-ssh/pkg/metrics"
	"xiaoshiai.cn/kube-ssh/pkg/node/access"
	"xiaoshiai.cn/kube-ssh/pkg/node/client"
	"xiaoshiai.cn/kube-ssh/pkg/node/target"
	"xiaoshiai.cn/kube-ssh/pkg/sshproxy"
	"xiaoshiai.cn/kube-ssh/pkg/target"
	"xiaoshiai.cn/kube-ssh/pkg/version"
)

const nodeIPPlaceholder = "{NodeIP}"

// Dependencies are the runtime collaborators built from raw Options.
//
// The SSH login path is intentionally staged:
//   - The gateway locates the Access named by the SSH username before any
//     credential is verified.
//   - Authenticator validates credentials and returns caller identity.
//   - Resolver maps the located Access to one connection target.
//   - Authorizer checks each shell/exec/SFTP/forward operation.
//   - A resolved target selects either the Pod backend or
//     SSHProxy for complete upstream SSH proxying.
//
// Tests and embedders may provide custom implementations directly instead of
// using Options-based construction.
type Dependencies struct {
	Start                   func(context.Context) error
	Stop                    func(context.Context) error
	Authenticator           authn.SSHAuthenticator
	NodeAuthenticator       authn.SSHAuthenticator
	NodeAccessAuthenticator authn.SSHAuthenticator
	Authorizer              authz.Authorizer
	Resolver                target.Resolver
	AccessPolicy            accesspolicy.AccessGetter
	NodeAccessPolicy        nodeaccess.Getter
	PodBackend              backend.Backend
	NodeBackend             backend.Backend
	SSHProxy                sshproxy.ConnectionConnector
	AuditRecorder           audit.Recorder
	Metrics                 metrics.Recorder
}

// Validate checks the collaborators required to locate an Access, authenticate,
// resolve, authorize, and audit connections. Start, Stop, Metrics, and
// target-specific adapters are optional; an adapter is needed only when its
// target kind is selected.
func (d Dependencies) Validate() error {
	if d.Authenticator == nil {
		return fmt.Errorf("authenticator is required")
	}
	if d.Authorizer == nil {
		return fmt.Errorf("authorizer is required")
	}
	if d.Resolver == nil {
		return fmt.Errorf("resolver is required")
	}
	if d.AccessPolicy == nil {
		return fmt.Errorf("access policy is required")
	}
	if d.AuditRecorder == nil {
		return fmt.Errorf("audit recorder is required")
	}
	return nil
}

func buildDependencies(ctx context.Context, opts *Options) (Dependencies, error) {
	if err := ctx.Err(); err != nil {
		return Dependencies{}, err
	}
	restConfig, err := loadKubernetesConfig(opts.Kubeconfig)
	if err != nil {
		return Dependencies{}, fmt.Errorf("load kubernetes config: %w", err)
	}
	kubeClient, err := kubernetes.NewForConfig(restConfig)
	if err != nil {
		return Dependencies{}, fmt.Errorf("create kubernetes client: %w", err)
	}
	metricsRecorder := buildMetrics(opts)
	accessRuntime, err := buildAccessPolicyRuntime(opts, kubeClient, restConfig, metricsRecorder)
	if err != nil {
		return Dependencies{}, fmt.Errorf("build access policy runtime: %w", err)
	}
	var sharedNodeClient *nodeclient.Client
	if opts.PodSSH.Transport == PodSSHTransportCRI || opts.NodeSSH.Enabled {
		sharedNodeClient, err = nodeclient.New(nodeclient.Options{
			Port: opts.Node.Port, ServerName: opts.Node.ServerName,
			CAFile: opts.Node.CAFile, Auth: opts.Node.Auth,
		})
		if err != nil {
			return Dependencies{}, fmt.Errorf("build shared node client: %w", err)
		}
	}

	podBackend, err := buildPodBackend(opts, kubeClient, restConfig, sharedNodeClient, metricsRecorder)
	if err != nil {
		return Dependencies{}, err
	}

	starters := []func(context.Context) error{accessRuntime.start}
	resolver := accessRuntime.resolver
	var nodeRuntime nodeSSHRuntime
	if opts.NodeSSH.Enabled {
		nodeRuntime, err = buildNodeSSHRuntime(opts, kubeClient, restConfig, sharedNodeClient, metricsRecorder)
		if err != nil {
			return Dependencies{}, fmt.Errorf("build node SSH runtime: %w", err)
		}
		starters = append(starters, nodeRuntime.start)
		resolver = &routingResolver{
			node:       nodeRuntime.nodeResolver,
			nodeAccess: nodeRuntime.nodeAccessResolver,
			access:     accessRuntime.resolver,
		}
	}

	authSet, err := buildAuthenticators(opts, accessRuntime.authenticator, nodeRuntime.authenticator)
	if err != nil {
		return Dependencies{}, fmt.Errorf("build authenticator: %w", err)
	}
	combinedAccessAuthorizer := accessRuntime.authorizer
	if nodeRuntime.authorizer != nil {
		combinedAccessAuthorizer = authz.Chain{accessRuntime.authorizer, nodeRuntime.authorizer}
	}
	authorizer, err := buildAuthorizer(opts, kubeClient, combinedAccessAuthorizer)
	if err != nil {
		return Dependencies{}, err
	}

	auditRecorder := audit.NewAsyncRecorder(audit.NewStdoutSink(nil), opts.Audit.QueueSize, metricsRecorder.AuditDelivery)
	return Dependencies{
		Start: startAll(starters...),
		Stop: func(ctx context.Context) error {
			flushTimeout := opts.Audit.FlushTimeout
			if flushTimeout <= 0 {
				flushTimeout = 5 * time.Second
			}
			flushCtx, cancel := context.WithTimeout(ctx, flushTimeout)
			defer cancel()
			return auditRecorder.Close(flushCtx)
		},
		Authenticator:           authSet.access,
		NodeAuthenticator:       authSet.node,
		NodeAccessAuthenticator: authSet.nodeAccess,
		Authorizer:              authorizer,
		Resolver:                resolver,
		AccessPolicy:            accessRuntime.accessPolicy,
		NodeAccessPolicy:        nodeRuntime.policy,
		PodBackend:              podBackend,
		NodeBackend:             nodeRuntime.backend,
		SSHProxy:                accessRuntime.sshProxy,
		AuditRecorder:           auditRecorder,
		Metrics:                 metricsRecorder,
	}, nil
}

type nodeSSHRuntime struct {
	start              func(context.Context) error
	authenticator      authn.SSHAuthenticator
	authorizer         authz.Authorizer
	nodeResolver       target.Resolver
	nodeAccessResolver target.Resolver
	policy             nodeaccess.Getter
	backend            backend.Backend
}

func buildNodeSSHRuntime(opts *Options, kubeClient kubernetes.Interface, restConfig *rest.Config, sharedNodeClient *nodeclient.Client, recorder metrics.Recorder) (nodeSSHRuntime, error) {
	accessClient, err := generatedclient.NewForConfig(restConfig)
	if err != nil {
		return nodeSSHRuntime{}, fmt.Errorf("create node access client: %w", err)
	}
	advertisedEndpoints, err := advertisedAccessEndpoints(opts.AdvertiseAddresses)
	if err != nil {
		return nodeSSHRuntime{}, err
	}
	nodeFactory := kubeinformers.NewSharedInformerFactory(kubeClient, 0)
	nodeInformer := nodeFactory.Core().V1().Nodes()
	secretInformer := nodeFactory.Core().V1().Secrets()
	nodeLister := nodeInformer.Lister()

	naFactory := generatedinformers.NewSharedInformerFactory(accessClient, 0)
	naInformer := naFactory.Ssh().V1().NodeAccesses()
	naCache := nodeaccess.NewPolicyCache(naInformer.Informer().GetIndexer(), secretInformer.Informer().GetIndexer(), opts.GatewayClassName)
	statusController := nodeaccess.NewStatusController(
		naCache,
		nodeLister,
		func(ctx context.Context, na *sshv1.NodeAccess) (*sshv1.NodeAccess, error) {
			return accessClient.SshV1().NodeAccesses().UpdateStatus(ctx, na, metav1.UpdateOptions{})
		},
		advertisedEndpoints,
	)
	if _, err := naInformer.Informer().AddEventHandler(statusController.NodeAccessEventHandler()); err != nil {
		return nodeSSHRuntime{}, err
	}
	if _, err := nodeInformer.Informer().AddEventHandler(statusController.NodeEventHandler()); err != nil {
		return nodeSSHRuntime{}, err
	}
	if _, err := secretInformer.Informer().AddEventHandler(statusController.SecretEventHandler()); err != nil {
		return nodeSSHRuntime{}, err
	}

	return nodeSSHRuntime{
		start: func(ctx context.Context) error {
			nodeFactory.Start(ctx.Done())
			naFactory.Start(ctx.Done())
			for _, ok := range nodeFactory.WaitForCacheSync(ctx.Done()) {
				if !ok {
					return fmt.Errorf("node informer cache sync failed")
				}
			}
			for _, ok := range naFactory.WaitForCacheSync(ctx.Done()) {
				if !ok {
					return fmt.Errorf("node access informer cache sync failed")
				}
			}
			statusController.Start(ctx)
			return nil
		},
		authenticator: nodeaccess.NewAuthenticator(naCache),
		authorizer: nodeaccess.NewAuthorizer(naCache, nodeLister, accesspolicy.CapabilityDefaults{
			Allow:                    accessCapabilities(opts.Policy.Defaults.Capabilities),
			LocalForwardDestinations: opts.Policy.Defaults.LocalForwardDestinations,
			RemoteForwardBinds:       opts.Policy.Defaults.RemoteForwardBinds,
		}),
		nodeResolver:       nodetarget.NewResolver(nodeLister),
		nodeAccessResolver: nodeaccess.NewResolver(naCache, nodeLister),
		policy:             naCache,
		backend:            backend.WithMetrics(nodehost.NewBackend(kubeClient, sharedNodeClient), recorder),
	}, nil
}

// startAll runs independent runtime starters concurrently against the gateway
// lifetime context without cancelling it when startup completes.
func startAll(starters ...func(context.Context) error) func(context.Context) error {
	return func(ctx context.Context) error {
		var group errgroup.Group
		for _, start := range starters {
			group.Go(func() error {
				return start(ctx)
			})
		}
		return group.Wait()
	}
}

func validatePolicyOptions(opts *Options) error {
	if opts.GatewayClassName != "" {
		if problems := validation.IsDNS1123Subdomain(opts.GatewayClassName); len(problems) > 0 {
			return fmt.Errorf("gateway class name %q is invalid: %s", opts.GatewayClassName, strings.Join(problems, ", "))
		}
	}
	if _, err := advertisedAccessEndpoints(opts.AdvertiseAddresses); err != nil {
		return err
	}
	for name, mode := range map[string]string{"defaults": opts.Policy.Defaults.ContainerMode, "limits": opts.Policy.Limits.ContainerMode} {
		if !slices.Contains([]string{"KubernetesDefault", "All", "None"}, mode) {
			return fmt.Errorf("policy %s container mode %q is invalid", name, mode)
		}
	}
	for name, patterns := range map[string][]string{
		"default local forward":  opts.Policy.Defaults.LocalForwardDestinations,
		"default remote forward": opts.Policy.Defaults.RemoteForwardBinds,
		"limit local forward":    opts.Policy.Limits.LocalForwardDestinations,
		"limit remote forward":   opts.Policy.Limits.RemoteForwardBinds,
	} {
		for _, pattern := range patterns {
			if pattern == "*" || pattern == "*:*" {
				continue
			}
			if _, _, err := net.SplitHostPort(pattern); err != nil {
				return fmt.Errorf("policy %s expression %q is invalid: %w", name, pattern, err)
			}
		}
	}
	return nil
}

func advertisedAccessEndpoints(addresses []string) ([]sshv1.AccessStatusEndpoint, error) {
	seen := map[string]struct{}{}
	result := make([]sshv1.AccessStatusEndpoint, 0, len(addresses))
	for _, value := range addresses {
		address := strings.TrimSpace(value)
		host, rawPort, err := net.SplitHostPort(address)
		if err != nil || host == "" {
			return nil, fmt.Errorf("advertise address %q must use host:port form", value)
		}
		if host != nodeIPPlaceholder && net.ParseIP(host) == nil {
			if problems := validation.IsDNS1123Subdomain(host); len(problems) > 0 {
				return nil, fmt.Errorf("advertise address %q has invalid host: %s", value, strings.Join(problems, ", "))
			}
		}
		port, err := strconv.Atoi(rawPort)
		if err != nil || port < 1 || port > 65535 {
			return nil, fmt.Errorf("advertise address %q has invalid port", value)
		}
		if _, exists := seen[address]; exists {
			continue
		}
		seen[address] = struct{}{}
		result = append(result, sshv1.AccessStatusEndpoint{Address: address})
	}
	return result, nil
}

type routingResolver struct {
	node       target.Resolver
	nodeAccess target.Resolver
	access     target.Resolver
}

func (r *routingResolver) Resolve(ctx context.Context, input target.ResolveInput) (*target.Target, error) {
	if loc, isNode, err := nodetarget.ParseLocator(input.SSHUser); isNode {
		if err != nil {
			return nil, err
		}
		if loc.AccessName != "" {
			return r.nodeAccess.Resolve(ctx, input)
		}
		return r.node.Resolve(ctx, input)
	}
	return r.access.Resolve(ctx, input)
}

type authenticatorSet struct {
	access     authn.SSHAuthenticator
	node       authn.SSHAuthenticator
	nodeAccess authn.SSHAuthenticator
}

func buildAuthenticators(opts *Options, accessAuthenticator, nodeAccessAuthenticator authn.SSHAuthenticator) (authenticatorSet, error) {
	if accessAuthenticator == nil {
		return authenticatorSet{}, fmt.Errorf("access authenticator is required")
	}
	staticPublicKey, err := authn.NewStaticPublicKeyAuthenticator(opts.Authentication.AuthorizedKeys)
	if err != nil {
		return authenticatorSet{}, err
	}
	staticPassword, err := authn.NewStaticPasswordAuthenticator(opts.Authentication.Passwords)
	if err != nil {
		return authenticatorSet{}, err
	}
	accessChain := []authn.SSHAuthenticator{staticPublicKey, staticPassword, accessAuthenticator}
	nodeChain := []authn.SSHAuthenticator{staticPublicKey, staticPassword}
	nodeAccessChain := []authn.SSHAuthenticator{staticPublicKey, staticPassword}
	if nodeAccessAuthenticator != nil {
		nodeAccessChain = append(nodeAccessChain, nodeAccessAuthenticator)
	}
	if opts.Authentication.Webhook.Enabled() {
		webhookAuthenticator, err := authn.NewWebhookAuthenticator(opts.Authentication.Webhook)
		if err != nil {
			return authenticatorSet{}, err
		}
		accessChain = append(accessChain, webhookAuthenticator)
		nodeChain = append(nodeChain, webhookAuthenticator)
		nodeAccessChain = append(nodeAccessChain, webhookAuthenticator)
	}
	if opts.Authentication.Anonymous {
		accessChain = append(accessChain, authn.Anonymous{})
	}
	return authenticatorSet{
		access:     authn.NewChain(accessChain...),
		node:       authn.NewChain(nodeChain...),
		nodeAccess: authn.NewChain(nodeAccessChain...),
	}, nil
}

func buildAuthorizer(opts *Options, kubeClient kubernetes.Interface, accessAuthorizer authz.Authorizer) (authz.Authorizer, error) {
	chain := authz.Chain{}
	if accessAuthorizer != nil {
		chain = append(chain, accessAuthorizer)
	}
	if opts.Authorization.KubernetesSAR {
		if opts.Authorization.Webhook.Enabled() {
			webhookAuthorizer, err := authz.NewWebhookAuthorizer(opts.Authorization.Webhook)
			if err != nil {
				return nil, err
			}
			chain = append(chain, webhookAuthorizer)
		}
		chain = append(chain, authz.NewKubernetesSARAuthorizer(kubeClient))
		return withPolicyGuards(opts, chain)
	}
	if opts.Authorization.Webhook.Enabled() {
		webhookAuthorizer, err := authz.NewWebhookAuthorizer(opts.Authorization.Webhook)
		if err != nil {
			return nil, err
		}
		chain = append(chain, webhookAuthorizer)
		return withPolicyGuards(opts, chain)
	}
	if opts.Authorization.AllowAll {
		chain = append(chain, authz.AllowAll{})
		return withPolicyGuards(opts, chain)
	}
	if len(chain) > 0 {
		return withPolicyGuards(opts, chain)
	}
	return nil, fmt.Errorf("authorization is not configured")
}

type policyGuardedAuthorizer struct {
	chain authz.Chain
}

func (a *policyGuardedAuthorizer) Authorize(ctx context.Context, req authz.Request) (authz.Decision, string, error) {
	return a.chain.Authorize(ctx, req)
}

func withPolicyGuards(opts *Options, next authz.Authorizer) (authz.Authorizer, error) {
	limits, err := parseCapabilities(opts.Policy.Limits.Capabilities)
	if err != nil {
		return nil, err
	}
	defaults, err := parseCapabilities(opts.Policy.Defaults.Capabilities)
	if err != nil {
		return nil, err
	}
	return &policyGuardedAuthorizer{chain: authz.Chain{
		authz.PolicyLimits{
			Capabilities:             limits,
			LocalForwardDestinations: opts.Policy.Limits.LocalForwardDestinations,
			RemoteForwardBinds:       opts.Policy.Limits.RemoteForwardBinds,
		},
		authz.PolicyLimits{
			Capabilities:             defaults,
			LocalForwardDestinations: opts.Policy.Defaults.LocalForwardDestinations,
			RemoteForwardBinds:       opts.Policy.Defaults.RemoteForwardBinds,
			SkipAccess:               true,
		},
		next,
	}}, nil
}

func buildMetrics(opts *Options) metrics.Recorder {
	if opts.Metrics.ListenAddress == "" {
		return metrics.NopRecorder{}
	}
	info := version.Get()
	return metrics.NewPrometheusRecorder(nil, metrics.PrometheusOptions{
		BuildInfo: metrics.BuildInfo{
			Version:   info.GitVersion,
			Commit:    info.GitCommit,
			BuildDate: info.BuildDate,
		},
	})
}

func buildPodBackend(opts *Options, kubeClient kubernetes.Interface, restConfig *rest.Config, sharedNodeClient *nodeclient.Client, recorder metrics.Recorder) (backend.Backend, error) {
	var transport backend.Backend
	switch opts.PodSSH.Transport {
	case PodSSHTransportCRI:
		if sharedNodeClient == nil {
			return nil, fmt.Errorf("build CRI transport: shared node client is required")
		}
		transport = cri.NewWithClient(kubeClient, sharedNodeClient)
	case PodSSHTransportAPIServer:
		transport = apiserver.New(kubeClient, restConfig, apiserver.Options{
			HelperPath: opts.Helper.Path, HelperRemoteDir: opts.Helper.RemoteDir, Metrics: recorder,
		})
	default:
		return nil, fmt.Errorf("pod SSH transport %q is invalid; use apiserver or cri", opts.PodSSH.Transport)
	}
	return backend.WithMetrics(transport, recorder), nil
}

func parseCapabilities(values []string) ([]authz.Capability, error) {
	capabilities := make([]authz.Capability, 0, len(values))
	for _, value := range values {
		if value == "*" {
			capabilities = append(capabilities, authz.Capability(value))
			continue
		}
		capability, err := authz.ParseCapability(value)
		if err != nil {
			return nil, err
		}
		capabilities = append(capabilities, capability)
	}
	return capabilities, nil
}
