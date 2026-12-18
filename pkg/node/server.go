// Package node runs the privileged node-local half of the Pod SSH CRI data plane.
package node

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/sync/errgroup"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	utilproxy "k8s.io/apimachinery/pkg/util/proxy"
	"k8s.io/apiserver/pkg/server/dynamiccertificates"
	runtimeapi "k8s.io/cri-api/pkg/apis/runtime/v1"
	"xiaoshiai.cn/kube-ssh/pkg/metrics"
	nodeclient "xiaoshiai.cn/kube-ssh/pkg/node/client"
	"xiaoshiai.cn/kube-ssh/pkg/version"
)

// Options configures the node-local data plane.
type Options struct {
	// ListenAddress is the HTTPS address for authenticated node streams.
	ListenAddress string `json:"listenAddress,omitempty"`
	// ManagementAddress is the HTTP address for /healthz, /readyz, and /metrics.
	ManagementAddress string `json:"managementAddress,omitempty"`
	// EnableCRI enables Pod CRI streaming routes. Nil defaults to true.
	EnableCRI *bool `json:"enableCRI,omitempty"`
	// EnableHost enables Node host-namespace SSH routes.
	EnableHost bool `json:"enableHost,omitempty"`
	// NodeName is this Node's Kubernetes name verified on host SSH routes.
	NodeName string `json:"nodeName,omitempty"`
	// HostHelperDir is the root-only hostPath directory for staging kube-ssh-helper.
	HostHelperDir string `json:"hostHelperDir,omitempty"`
	// HostGracePeriod is the interval between SIGTERM and SIGKILL on cancellation.
	HostGracePeriod time.Duration `json:"hostGracePeriod,omitempty"`
	// RuntimeEndpoints lists candidate CRI v1 Unix socket endpoints.
	RuntimeEndpoints []string `json:"runtimeEndpoints,omitempty"`
	// HelperPath is the local path to the static kube-ssh-helper binary.
	HelperPath string `json:"helperPath,omitempty"`
	// HelperRemoteDir is the target container directory for CRI helper injection.
	HelperRemoteDir string `json:"helperRemoteDir,omitempty"`
	// TLSCertFile is the PEM serving certificate file for the stream listener.
	TLSCertFile string `json:"tlsCertFile,omitempty"`
	// TLSKeyFile is the PEM private key file for the stream listener.
	TLSKeyFile string `json:"tlsKeyFile,omitempty"`
	// Auth configures gateway request verification.
	Auth nodeclient.AuthOptions `json:"auth,omitempty"`
	// ShutdownTimeout bounds graceful stream draining during shutdown.
	ShutdownTimeout time.Duration `json:"shutdownTimeout,omitempty"`
	// RuntimeTimeout bounds the startup CRI health check.
	RuntimeTimeout time.Duration `json:"runtimeTimeout,omitempty"`
}

func (o Options) criEnabled() bool {
	if o.EnableCRI == nil {
		return true
	}
	return *o.EnableCRI
}

type server struct {
	options         Options
	auth            peerAuthenticator
	runtime         runtimeClient
	helper          *helperManager
	host            *HostHandler
	metrics         *metrics.PrometheusRecorder
	streamMu        sync.Mutex
	activeStreams   int
	streamsDraining bool
	streamsDrained  chan struct{}
	runtimeEndpoint string
}

var defaultRuntimeEndpoints = []string{
	"unix:///run/containerd/containerd.sock",
	"unix:///run/crio/crio.sock",
	"unix:///run/k3s/containerd/containerd.sock",
	"unix:///run/k0s/containerd.sock",
	"unix:///run/cri-dockerd.sock",
}

// Run serves the node-local data plane until ctx is cancelled.
func Run(ctx context.Context, options Options) error {
	options = defaultOptions(options)
	if err := validateOptions(options); err != nil {
		return err
	}
	auth, err := newPeerAuthenticator(options.Auth)
	if err != nil {
		return err
	}
	tlsConfig, tlsRuntime, err := loadServerTLS(options)
	if err != nil {
		return err
	}
	var (
		runtime         runtimeClient
		runtimeEndpoint string
	)
	if options.criEnabled() {
		conn, selectedRuntime, endpoint, err := selectRuntime(ctx, options.RuntimeEndpoints, options.RuntimeTimeout)
		if err != nil {
			return err
		}
		defer conn.Close()
		runtime = selectedRuntime
		runtimeEndpoint = endpoint
	}

	var hostHandler *HostHandler
	if options.EnableHost {
		runner := NewNSenterRunner(options.HostGracePeriod)
		hostHelper := NewHostHelperManager(runner, options.HelperPath, options.HostHelperDir)
		hostHandler, err = NewHostHandler(options.NodeName, runner, hostHelper)
		if err != nil {
			return err
		}
	}

	srv := newServer(ctx, options, runtime, runtimeEndpoint, hostHandler, auth)
	return srv.serve(ctx, tlsConfig, tlsRuntime)
}

func defaultOptions(options Options) Options {
	if options.ListenAddress == "" {
		options.ListenAddress = ":" + strconv.Itoa(nodeclient.DefaultNodeStreamPort)
	}
	if options.ManagementAddress == "" {
		options.ManagementAddress = ":" + strconv.Itoa(nodeclient.DefaultNodeMetricsPort)
	}
	if len(options.RuntimeEndpoints) == 0 {
		options.RuntimeEndpoints = append([]string(nil), defaultRuntimeEndpoints...)
	}
	if options.ShutdownTimeout <= 0 {
		options.ShutdownTimeout = 30 * time.Second
	}
	if options.RuntimeTimeout <= 0 {
		options.RuntimeTimeout = 10 * time.Second
	}
	if options.HostHelperDir == "" {
		options.HostHelperDir = DefaultHostHelperDir
	}
	if options.HostGracePeriod <= 0 {
		options.HostGracePeriod = DefaultHostGracePeriod
	}
	options.Auth = options.Auth.WithDefaults()
	return options
}

func validateOptions(options Options) error {
	if !options.criEnabled() && !options.EnableHost {
		return fmt.Errorf("at least one of CRI mode or host mode must be enabled")
	}
	if err := options.Auth.ValidateNode(); err != nil {
		return err
	}
	if options.criEnabled() {
		for _, endpoint := range options.RuntimeEndpoints {
			if !strings.HasPrefix(endpoint, "unix://") {
				return fmt.Errorf("CRI runtime endpoint %q must use unix://", endpoint)
			}
		}
	}
	if options.EnableHost && options.NodeName == "" {
		return fmt.Errorf("node name is required when host mode is enabled")
	}
	if info, err := os.Stat(options.HelperPath); err != nil {
		return fmt.Errorf("stat helper binary: %w", err)
	} else if !info.Mode().
		IsRegular() {
		return fmt.Errorf("helper path %q is not a regular file", options.HelperPath)
	}
	return nil
}

func newServer(ctx context.Context, options Options, runtime runtimeClient, runtimeEndpoint string, host *HostHandler, auth peerAuthenticator) *server {
	info := version.Get()
	recorder := metrics.NewPrometheusRecorder(nil, metrics.PrometheusOptions{
		Namespace: "kube_ssh_node",
		BuildInfo: metrics.BuildInfo{Version: info.GitVersion, Commit: info.GitCommit, BuildDate: info.BuildDate},
	})
	var helper *helperManager
	if runtime != nil {
		helper = newHelperManager(ctx, runtime, options.HelperPath, options.HelperRemoteDir)
	}
	return &server{
		options:         options,
		auth:            auth,
		runtime:         runtime,
		helper:          helper,
		host:            host,
		metrics:         recorder,
		runtimeEndpoint: runtimeEndpoint,
	}
}

func (s *server) serve(ctx context.Context, tlsConfig *tls.Config, tlsRuntime *dynamicTLSRuntime) error {
	streamServer := &http.Server{
		Addr: s.options.ListenAddress, Handler: s.streamHandler(), TLSConfig: tlsConfig,
		ReadHeaderTimeout: 10 * time.Second, IdleTimeout: 90 * time.Second,
	}
	managementServer := &http.Server{
		Addr: s.options.ManagementAddress, Handler: s.managementHandler(),
		ReadHeaderTimeout: 5 * time.Second,
	}
	streamListener, err := net.Listen("tcp", s.options.ListenAddress)
	if err != nil {
		return fmt.Errorf("listen for node streams: %w", err)
	}
	defer streamListener.Close()
	managementListener, err := net.Listen("tcp", s.options.ManagementAddress)
	if err != nil {
		return fmt.Errorf("listen for node management: %w", err)
	}
	defer managementListener.Close()

	group, groupCtx := errgroup.WithContext(ctx)
	group.Go(func() error {
		tlsRuntime.Run(groupCtx)
		return nil
	})
	group.Go(func() error {
		err := streamServer.ServeTLS(streamListener, "", "")
		if groupCtx.Err() != nil && (errors.Is(err, http.ErrServerClosed) || errors.Is(err, net.ErrClosed)) {
			return nil
		}
		return fmt.Errorf("serve node streams: %w", err)
	})
	group.Go(func() error {
		err := managementServer.Serve(managementListener)
		if groupCtx.Err() != nil && (errors.Is(err, http.ErrServerClosed) || errors.Is(err, net.ErrClosed)) {
			return nil
		}
		return fmt.Errorf("serve node management: %w", err)
	})
	group.Go(func() error {
		<-groupCtx.Done()
		shutdownCtx, cancel := context.WithTimeout(context.Background(), s.options.ShutdownTimeout)
		defer cancel()
		drained := s.startStreamDrain()
		_ = streamListener.Close()
		_ = managementListener.Close()
		managementErr := managementServer.Shutdown(shutdownCtx)
		streamErr := streamServer.Shutdown(shutdownCtx)
		select {
		case <-drained:
		case <-shutdownCtx.Done():
		}
		return errors.Join(managementErr, streamErr)
	})

	slog.Info("kube-ssh node started", "listen", s.options.ListenAddress, "management_listen", s.options.ManagementAddress, "runtime_endpoint", s.runtimeEndpoint)
	if err := group.Wait(); err != nil {
		return err
	}
	return ctx.Err()
}

func (s *server) managementHandler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", s.handleHealth)
	mux.HandleFunc("GET /readyz", s.handleReady)
	mux.Handle("GET /metrics", s.metrics.Handler())
	return mux
}

func (s *server) handleHealth(w http.ResponseWriter, _ *http.Request) {
	_, _ = w.Write([]byte("ok\n"))
}

func (s *server) handleReady(w http.ResponseWriter, r *http.Request) {
	if s.runtime != nil {
		if err := s.checkRuntime(r.Context()); err != nil {
			http.Error(w, err.Error(), http.StatusServiceUnavailable)
			return
		}
	}
	if s.host != nil {
		if err := s.host.Ready(r.Context()); err != nil {
			http.Error(w, err.Error(), http.StatusServiceUnavailable)
			return
		}
	}
	_, _ = w.Write([]byte("ok\n"))
}

func (s *server) streamHandler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /"+nodeclient.APIVersion+"/exec/{namespace}/{pod}/{uid}/{container}", s.requireCRI(s.observe("exec", s.handleExec)))
	mux.HandleFunc("POST /"+nodeclient.APIVersion+"/helper/{namespace}/{pod}/{uid}/{container}/{capability}", s.requireCRI(s.observe("helper", s.handleHelper)))
	mux.HandleFunc("POST /"+nodeclient.APIVersion+"/portforward/{namespace}/{pod}/{uid}", s.requireCRI(s.observe("portforward", s.handlePortForward)))
	mux.HandleFunc("POST /"+nodeclient.APIVersion+"/node/{nodeName}/exec", s.requireHost(s.observe("node_exec", func(w http.ResponseWriter, r *http.Request) { s.host.HandleExec(w, r) })))
	mux.HandleFunc("POST /"+nodeclient.APIVersion+"/node/{nodeName}/helper/{capability}", s.requireHost(s.observe("node_helper", func(w http.ResponseWriter, r *http.Request) { s.host.HandleHelper(w, r) })))
	mux.HandleFunc("POST /"+nodeclient.APIVersion+"/node/{nodeName}/portforward", s.requireHost(s.observe("node_portforward", func(w http.ResponseWriter, r *http.Request) { s.host.HandlePortForward(w, r) })))
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if err := s.auth.Authenticate(r); err != nil {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		mux.ServeHTTP(w, r)
	})
}

func (s *server) requireCRI(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if s.runtime == nil {
			http.Error(w, "CRI mode is disabled on this node", http.StatusNotImplemented)
			return
		}
		next(w, r)
	}
}

func (s *server) requireHost(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if s.host == nil {
			http.Error(w, "host mode is disabled on this node", http.StatusForbidden)
			return
		}
		next(w, r)
	}
}

func (s *server) observe(operation string, handler http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !s.beginStream() {
			http.Error(w, "node data plane is draining", http.StatusServiceUnavailable)
			return
		}
		defer s.endStream()
		s.metrics.StreamOpened(operation)
		defer s.metrics.StreamClosed(operation)
		handler(w, r)
	}
}

func (s *server) beginStream() bool {
	s.streamMu.Lock()
	defer s.streamMu.Unlock()
	if s.streamsDraining {
		return false
	}
	s.activeStreams++
	return true
}

func (s *server) endStream() {
	s.streamMu.Lock()
	s.activeStreams--
	if s.streamsDraining && s.activeStreams == 0 && s.streamsDrained != nil {
		close(s.streamsDrained)
		s.streamsDrained = nil
	}
	s.streamMu.Unlock()
}

func (s *server) startStreamDrain() <-chan struct{} {
	s.streamMu.Lock()
	defer s.streamMu.Unlock()
	s.streamsDraining = true
	drained := make(chan struct{})
	if s.activeStreams == 0 {
		close(drained)
	} else {
		s.streamsDrained = drained
	}
	return drained
}

func (s *server) handleExec(w http.ResponseWriter, r *http.Request) {
	identity := requestIdentity(r)
	if err := validateIdentity(identity, true); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	target, err := resolveRuntimeTarget(r.Context(), s.runtime, identity, true)
	if err != nil {
		http.Error(w, err.Error(), http.StatusNotFound)
		return
	}
	query := r.URL.Query()
	response, err := s.runtime.Exec(r.Context(), &runtimeapi.ExecRequest{
		ContainerId: target.ContainerID,
		Cmd:         query[nodeclient.QueryCommand],
		Stdin:       queryBool(query, nodeclient.QueryStdin),
		Stdout:      queryBool(query, nodeclient.QueryStdout),
		Stderr:      queryBool(query, nodeclient.QueryStderr),
		Tty:         queryBool(query, nodeclient.QueryTTY),
	})
	if err != nil {
		http.Error(w, "prepare CRI exec: "+err.Error(), http.StatusServiceUnavailable)
		return
	}
	s.proxyStream(w, r, response.Url)
}

func (s *server) handleHelper(w http.ResponseWriter, r *http.Request) {
	identity := requestIdentity(r)
	if err := validateIdentity(identity, true); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	target, err := resolveRuntimeTarget(r.Context(), s.runtime, identity, true)
	if err != nil {
		http.Error(w, err.Error(), http.StatusNotFound)
		return
	}
	capability := r.PathValue("capability")
	helperPath, err := s.helper.prepare(r.Context(), target.ContainerID, capability)
	if err != nil {
		http.Error(w, err.Error(), http.StatusServiceUnavailable)
		return
	}
	query := r.URL.Query()
	command := append([]string{helperPath}, query[nodeclient.QueryArgument]...)
	response, err := s.runtime.Exec(r.Context(), &runtimeapi.ExecRequest{
		ContainerId: target.ContainerID, Cmd: command,
		Stdin: queryBool(query, nodeclient.QueryStdin), Stdout: queryBool(query, nodeclient.QueryStdout), Stderr: queryBool(query, nodeclient.QueryStderr),
	})
	if err != nil {
		http.Error(w, "prepare helper exec: "+err.Error(), http.StatusServiceUnavailable)
		return
	}
	s.proxyStream(w, r, response.Url)
}

func (s *server) handlePortForward(w http.ResponseWriter, r *http.Request) {
	identity := requestIdentity(r)
	if err := validateIdentity(identity, false); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	target, err := resolveRuntimeTarget(r.Context(), s.runtime, identity, false)
	if err != nil {
		http.Error(w, err.Error(), http.StatusNotFound)
		return
	}
	port, err := strconv.ParseInt(r.URL.Query().
		Get(nodeclient.QueryPort), 10, 32)
	if err != nil || port < 1 || port > 65535 {
		http.Error(w, "invalid port", http.StatusBadRequest)
		return
	}
	response, err := s.runtime.PortForward(r.Context(), &runtimeapi.PortForwardRequest{PodSandboxId: target.SandboxID, Port: []int32{int32(port)}})
	if err != nil {
		http.Error(w, "prepare CRI port-forward: "+err.Error(), http.StatusServiceUnavailable)
		return
	}
	s.proxyStream(w, r, response.Url)
}

func (s *server) proxyStream(w http.ResponseWriter, r *http.Request, rawURL string) {
	target, err := parseStreamingURL(rawURL)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadGateway)
		return
	}
	var transport http.RoundTripper
	if target.Scheme == "https" {
		// CRI returns a short-lived capability URL but no CA material for its
		// streaming server. The URL comes from the privileged local Unix socket.
		transport = &http.Transport{TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12, InsecureSkipVerify: true}} // #nosec G402
	}
	handler := utilproxy.NewUpgradeAwareHandler(target, transport, false, false, proxyResponder{})
	handler.ServeHTTP(w, r)
}

func (s *server) checkRuntime(ctx context.Context) error {
	return checkRuntime(ctx, s.runtime)
}

func checkRuntime(ctx context.Context, runtime runtimeClient) error {
	if _, err := runtime.Version(ctx, &runtimeapi.VersionRequest{Version: "0.1.0"}); err != nil {
		return fmt.Errorf("CRI v1 version check: %w", err)
	}
	status, err := runtime.Status(ctx, &runtimeapi.StatusRequest{})
	if err != nil {
		return fmt.Errorf("CRI status: %w", err)
	}
	if status.Status == nil {
		return fmt.Errorf("CRI runtime returned no status")
	}
	for _, condition := range status.Status.GetConditions() {
		if condition.Type == runtimeapi.RuntimeReady && condition.Status {
			return nil
		}
	}
	return fmt.Errorf("CRI runtime is not ready")
}

func selectRuntime(ctx context.Context, endpoints []string, timeout time.Duration) (*grpc.ClientConn, runtimeClient, string, error) {
	var failures []error
	for _, endpoint := range endpoints {
		socketPath := strings.TrimPrefix(endpoint, "unix://")
		info, err := os.Stat(socketPath)
		if err != nil {
			failures = append(failures, fmt.Errorf("%s: stat socket: %w", endpoint, err))
			continue
		}
		if info.Mode()&os.ModeSocket == 0 {
			failures = append(failures, fmt.Errorf("%s: %s is not a Unix socket", endpoint, socketPath))
			continue
		}
		conn, err := grpc.NewClient(endpoint, grpc.WithTransportCredentials(insecure.NewCredentials()))
		if err != nil {
			failures = append(failures, fmt.Errorf("%s: %w", endpoint, err))
			continue
		}
		runtime := runtimeapi.NewRuntimeServiceClient(conn)
		checkCtx, cancel := context.WithTimeout(ctx, timeout)
		err = checkRuntime(checkCtx, runtime)
		cancel()
		if err != nil {
			_ = conn.Close()
			failures = append(failures, fmt.Errorf("%s: %w", endpoint, err))
			if ctx.Err() != nil {
				break
			}
			continue
		}
		return conn, runtime, endpoint, nil
	}
	return nil, nil, "", fmt.Errorf("no ready CRI v1 endpoint: %w", errors.Join(failures...))
}

type proxyResponder struct{}

func (proxyResponder) Error(w http.ResponseWriter, _ *http.Request, err error) {
	http.Error(w, "stream proxy: "+err.Error(), http.StatusBadGateway)
}

func requestIdentity(r *http.Request) podIdentity {
	return podIdentity{Namespace: r.PathValue("namespace"), Name: r.PathValue("pod"), UID: r.PathValue("uid"), Container: r.PathValue("container")}
}

func validateIdentity(identity podIdentity, needContainer bool) error {
	if identity.Namespace == "" || identity.Name == "" || identity.UID == "" {
		return fmt.Errorf("namespace, pod, and uid are required")
	}
	if needContainer && identity.Container == "" {
		return fmt.Errorf("container is required")
	}
	return nil
}

func queryBool(values url.Values, key string) bool {
	value, _ := strconv.ParseBool(values.Get(key))
	return value
}

type dynamicTLSRuntime struct {
	servingCert *dynamiccertificates.DynamicCertKeyPairContent
	controller  *dynamiccertificates.DynamicServingCertificateController
}

func (r *dynamicTLSRuntime) Run(ctx context.Context) {
	group, groupCtx := errgroup.WithContext(ctx)
	group.Go(func() error {
		r.servingCert.Run(groupCtx, 1)
		return nil
	})
	group.Go(func() error {
		r.controller.Run(1, groupCtx.Done())
		return nil
	})
	_ = group.Wait()
}

func loadServerTLS(options Options) (*tls.Config, *dynamicTLSRuntime, error) {
	if options.TLSCertFile == "" || options.TLSKeyFile == "" {
		return nil, nil, fmt.Errorf("node TLS certificate and key files are required")
	}
	servingCert, err := dynamiccertificates.NewDynamicServingContentFromFiles("kube-ssh-node-serving-cert", options.TLSCertFile, options.TLSKeyFile)
	if err != nil {
		return nil, nil, fmt.Errorf("load node server certificate: %w", err)
	}
	tlsConfig := &tls.Config{MinVersion: tls.VersionTLS13}
	controller := dynamiccertificates.NewDynamicServingCertificateController(tlsConfig, nil, servingCert, nil, nil)
	servingCert.AddListener(controller)
	if err := controller.RunOnce(); err != nil {
		return nil, nil, fmt.Errorf("initialize node TLS configuration: %w", err)
	}
	tlsConfig.GetConfigForClient = controller.GetConfigForClient
	return tlsConfig, &dynamicTLSRuntime{servingCert: servingCert, controller: controller}, nil
}
