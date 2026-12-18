package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/spf13/cobra"
	"xiaoshiai.cn/kube-ssh/pkg/flagenv"
	"xiaoshiai.cn/kube-ssh/pkg/node"
	nodeclient "xiaoshiai.cn/kube-ssh/pkg/node/client"
	"xiaoshiai.cn/kube-ssh/pkg/version"
)

func main() {
	if err := newCommand().
		Execute(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func newCommand() *cobra.Command {
	enableCRI := true
	options := node.Options{
		ListenAddress:     fmt.Sprintf(":%d", nodeclient.DefaultNodeStreamPort),
		ManagementAddress: fmt.Sprintf(":%d", nodeclient.DefaultNodeMetricsPort),
		EnableCRI:         &enableCRI,
		HostHelperDir:     node.DefaultHostHelperDir,
		HostGracePeriod:   node.DefaultHostGracePeriod,
		HelperPath:        "/usr/local/bin/kube-ssh-helper",
		HelperRemoteDir:   "/tmp",
		Auth:              nodeclient.AuthOptions{OIDC: nodeclient.OIDCAuthOptions{Audience: nodeclient.DefaultOIDCAudience}},
		ShutdownTimeout:   30 * time.Second,
		RuntimeTimeout:    10 * time.Second,
	}
	command := &cobra.Command{
		Use:   "kube-ssh-node",
		Short: "Node-local CRI streaming data plane for kube-ssh",
		Version: version.Get().
			String(),
		PreRunE: func(cmd *cobra.Command, _ []string) error {
			return flagenv.Load(cmd.Flags())
		},
		RunE: func(_ *cobra.Command, _ []string) error {
			ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
			defer stop()
			if err := node.Run(ctx, options); err != nil && !errors.Is(err, context.Canceled) {
				return err
			}
			return nil
		},
	}
	f := command.Flags()
	f.StringVar(&options.ListenAddress, "listen-address", options.ListenAddress, "mTLS streaming listen address")
	f.StringVar(&options.ManagementAddress, "management-listen-address", options.ManagementAddress, "health and metrics listen address")
	f.BoolVar(&enableCRI, "enable-cri", enableCRI, "enable Pod CRI streaming routes")
	f.BoolVar(&options.EnableHost, "enable-host", options.EnableHost, "enable Node host SSH routes")
	f.StringVar(&options.NodeName, "node-name", options.NodeName, "Kubernetes Node name for host SSH route verification")
	f.StringVar(&options.HostHelperDir, "host-helper-dir", options.HostHelperDir, "host directory for staging kube-ssh-helper")
	f.DurationVar(&options.HostGracePeriod, "host-grace-period", options.HostGracePeriod, "time between SIGTERM and SIGKILL for cancelled host process groups")
	f.StringArrayVar(&options.RuntimeEndpoints, "runtime-endpoint", options.RuntimeEndpoints, "candidate CRI v1 runtime endpoint; repeatable, checked in order")
	f.StringVar(&options.HelperPath, "helper-path", options.HelperPath, "node-local helper binary")
	f.StringVar(&options.HelperRemoteDir, "helper-remote-dir", options.HelperRemoteDir, "target-container helper directory")
	f.StringVar(&options.TLSCertFile, "tls-cert-file", options.TLSCertFile, "node server certificate")
	f.StringVar(&options.TLSKeyFile, "tls-key-file", options.TLSKeyFile, "node server private key")
	f.StringVar(&options.Auth.Mode, "node-auth-mode", options.Auth.Mode, "gateway authentication mode: oidc, kubernetes, or signed")
	f.StringVar(&options.Auth.OIDC.Issuer, "node-auth-oidc-issuer", options.Auth.OIDC.Issuer, "expected OIDC issuer")
	f.StringVar(&options.Auth.OIDC.Audience, "node-auth-oidc-audience", options.Auth.OIDC.Audience, "required OIDC audience")
	f.StringVar(&options.Auth.OIDC.Subject, "node-auth-oidc-subject", options.Auth.OIDC.Subject, "required OIDC subject")
	f.StringVar(&options.Auth.OIDC.JWKSURL, "node-auth-oidc-jwks-url", options.Auth.OIDC.JWKSURL, "OIDC JWKS URL; empty uses issuer discovery")
	f.StringVar(&options.Auth.OIDC.CAFile, "node-auth-oidc-ca-file", options.Auth.OIDC.CAFile, "CA bundle for OIDC discovery and JWKS")
	f.StringVar(&options.Auth.OIDC.JWKSTokenFile, "node-auth-oidc-jwks-token-file", options.Auth.OIDC.JWKSTokenFile, "bearer token file for JWKS requests")
	f.StringVar(&options.Auth.Signed.KeyID, "node-auth-signed-key-id", options.Auth.Signed.KeyID, "expected Ed25519 key identifier")
	f.StringVar(&options.Auth.Signed.PublicKeyFile, "node-auth-signed-public-key-file", options.Auth.Signed.PublicKeyFile, "PKIX Ed25519 public keys allowed to sign gateway requests")
	f.DurationVar(&options.ShutdownTimeout, "shutdown-timeout", options.ShutdownTimeout, "maximum graceful shutdown duration")
	f.DurationVar(&options.RuntimeTimeout, "runtime-timeout", options.RuntimeTimeout, "startup CRI health check timeout")
	return command
}
