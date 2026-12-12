package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"strings"
	"syscall"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
	"xiaoshiai.cn/kube-ssh/pkg/authn"
	"xiaoshiai.cn/kube-ssh/pkg/flagenv"
	"xiaoshiai.cn/kube-ssh/pkg/gateway"
	"xiaoshiai.cn/kube-ssh/pkg/version"
)

const exitFailure = 1

func main() {
	if err := newRootCmd().
		Execute(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(exitFailure)
	}
}

func newRootCmd() *cobra.Command {
	opts := gateway.NewDefaultOptions()
	var authorizedKeys []string
	var passwords []string

	cmd := &cobra.Command{
		Use:   "kube-ssh",
		Short: "SSH gateway for Kubernetes Pods and upstream SSH servers",
		Version: version.Get().
			String(),
		PreRunE: func(cmd *cobra.Command, _ []string) error {
			return flagenv.Load(cmd.Flags())
		},
		RunE: func(cmd *cobra.Command, _ []string) error {
			entries, err := parseAuthorizedKeys(authorizedKeys)
			if err != nil {
				return err
			}
			opts.Authentication.AuthorizedKeys = entries
			passwordEntries, err := parsePasswords(passwords)
			if err != nil {
				return err
			}
			opts.Authentication.Passwords = passwordEntries
			logEffectiveConfig(cmd.Flags())

			ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
			defer stop()
			if err := gateway.Run(ctx, opts); err != nil && !errors.Is(err, context.Canceled) {
				return err
			}
			return nil
		},
	}

	f := cmd.Flags()
	f.StringVar(&opts.ListenAddress, "listen-address", opts.ListenAddress, "SSH listen address")
	f.StringVar(&opts.GatewayClassName, "gateway-class-name", opts.GatewayClassName, "gateway class name; empty handles only Access objects without a class")
	f.StringArrayVar(&opts.AdvertiseAddresses, "advertise-address", opts.AdvertiseAddresses, "gateway address to publish in matching Access status, as host:port or {NodeIP}:port; repeatable")
	f.StringVar(&opts.Kubeconfig, "kubeconfig", opts.Kubeconfig, "path to kubeconfig")
	f.StringVar(&opts.HostKeyFile, "host-key-file", opts.HostKeyFile, "path to SSH host private key PEM file")
	f.DurationVar(&opts.SSHProxy.ConnectTimeout, "external-ssh-connect-timeout", opts.SSHProxy.ConnectTimeout, "timeout for dialing and authenticating an upstream SSH server")
	f.StringVar(&opts.PodSSH.Transport, "managed-transport", opts.PodSSH.Transport, "Pod SSH transport: apiserver or cri")
	f.IntVar(&opts.PodSSH.Node.Port, "node-port", opts.PodSSH.Node.Port, "node data-plane HTTPS streaming port")
	f.StringVar(&opts.PodSSH.Node.ServerName, "node-server-name", opts.PodSSH.Node.ServerName, "node data-plane TLS server name")
	f.StringVar(&opts.PodSSH.Node.CAFile, "node-ca-file", opts.PodSSH.Node.CAFile, "node data-plane CA bundle")
	f.StringVar(&opts.PodSSH.Node.Auth.Mode, "node-auth-mode", opts.PodSSH.Node.Auth.Mode, "node data-plane authentication mode: oidc, kubernetes, or signed")
	f.StringVar(&opts.PodSSH.Node.Auth.OIDC.Issuer, "node-auth-oidc-issuer", opts.PodSSH.Node.Auth.OIDC.Issuer, "expected OIDC issuer")
	f.StringVar(&opts.PodSSH.Node.Auth.OIDC.Audience, "node-auth-oidc-audience", opts.PodSSH.Node.Auth.OIDC.Audience, "required OIDC audience")
	f.StringVar(&opts.PodSSH.Node.Auth.OIDC.Subject, "node-auth-oidc-subject", opts.PodSSH.Node.Auth.OIDC.Subject, "required OIDC subject")
	f.StringVar(&opts.PodSSH.Node.Auth.OIDC.JWKSURL, "node-auth-oidc-jwks-url", opts.PodSSH.Node.Auth.OIDC.JWKSURL, "OIDC JWKS URL; empty uses issuer discovery")
	f.StringVar(&opts.PodSSH.Node.Auth.OIDC.CAFile, "node-auth-oidc-ca-file", opts.PodSSH.Node.Auth.OIDC.CAFile, "CA bundle for OIDC discovery and JWKS")
	f.StringVar(&opts.PodSSH.Node.Auth.OIDC.TokenFile, "node-auth-oidc-token-file", opts.PodSSH.Node.Auth.OIDC.TokenFile, "projected ServiceAccount token presented to nodes")
	f.StringVar(&opts.PodSSH.Node.Auth.Signed.KeyID, "node-auth-signed-key-id", opts.PodSSH.Node.Auth.Signed.KeyID, "Ed25519 key identifier")
	f.StringVar(&opts.PodSSH.Node.Auth.Signed.PrivateKeyFile, "node-auth-signed-private-key-file", opts.PodSSH.Node.Auth.Signed.PrivateKeyFile, "PKCS#8 Ed25519 private key for request signing")
	f.StringVar(&opts.Policy.Defaults.ContainerMode, "policy-default-container-mode", opts.Policy.Defaults.ContainerMode, "default container policy: KubernetesDefault, All, or None")
	f.StringArrayVar(&opts.Policy.Defaults.Capabilities, "policy-default-capability", opts.Policy.Defaults.Capabilities, "default SSH capability; repeatable, * allows all")
	f.StringArrayVar(&opts.Policy.Defaults.EnvAllowlist, "policy-default-env", opts.Policy.Defaults.EnvAllowlist, "default client environment pattern; repeatable")
	f.StringArrayVar(&opts.Policy.Defaults.LocalForwardDestinations, "policy-default-local-forward", opts.Policy.Defaults.LocalForwardDestinations, "default local forward host:port expression; repeatable")
	f.StringArrayVar(&opts.Policy.Defaults.RemoteForwardBinds, "policy-default-remote-forward", opts.Policy.Defaults.RemoteForwardBinds, "default remote forward bind expression; repeatable")
	f.StringVar(&opts.Policy.Defaults.DefaultShell, "policy-default-shell", opts.Policy.Defaults.DefaultShell, "default shell executable")
	f.DurationVar(&opts.Policy.Defaults.IdleTimeout, "policy-default-idle-timeout", opts.Policy.Defaults.IdleTimeout, "default maximum idle period; 0 disables")
	f.DurationVar(&opts.Policy.Defaults.MaxDuration, "policy-default-max-duration", opts.Policy.Defaults.MaxDuration, "default maximum connection lifetime; 0 disables")
	f.StringVar(&opts.Policy.Limits.ContainerMode, "policy-limit-container-mode", opts.Policy.Limits.ContainerMode, "container policy limit: KubernetesDefault, All, or None")
	f.StringArrayVar(&opts.Policy.Limits.Capabilities, "policy-limit-capability", opts.Policy.Limits.Capabilities, "allowed SSH capability limit; repeatable, * allows all")
	f.StringArrayVar(&opts.Policy.Limits.EnvAllowlist, "policy-limit-env", opts.Policy.Limits.EnvAllowlist, "allowed client environment limit; repeatable")
	f.StringArrayVar(&opts.Policy.Limits.LocalForwardDestinations, "policy-limit-local-forward", opts.Policy.Limits.LocalForwardDestinations, "allowed local forward host:port limit; repeatable")
	f.StringArrayVar(&opts.Policy.Limits.RemoteForwardBinds, "policy-limit-remote-forward", opts.Policy.Limits.RemoteForwardBinds, "allowed remote forward bind limit; repeatable")
	f.StringArrayVar(&opts.Policy.Limits.Shells, "policy-limit-shell", opts.Policy.Limits.Shells, "allowed shell executable limit; repeatable")
	f.DurationVar(&opts.Policy.Limits.IdleTimeout, "policy-limit-idle-timeout", opts.Policy.Limits.IdleTimeout, "maximum permitted idle timeout; 0 disables the limit")
	f.DurationVar(&opts.Policy.Limits.MaxDuration, "policy-limit-max-duration", opts.Policy.Limits.MaxDuration, "maximum permitted connection lifetime; 0 disables the limit")
	f.StringVar(&opts.Metrics.ListenAddress, "metrics-listen-address", opts.Metrics.ListenAddress, "metrics and health HTTP listen address; empty disables the server")
	f.StringVar(&opts.Metrics.Path, "metrics-path", opts.Metrics.Path, "metrics HTTP path")
	f.IntVar(&opts.Audit.QueueSize, "audit-queue-size", opts.Audit.QueueSize, "maximum queued audit events before new events are dropped")
	f.DurationVar(&opts.Audit.FlushTimeout, "audit-flush-timeout", opts.Audit.FlushTimeout, "maximum shutdown time for flushing audit events")
	f.StringVar(&opts.Helper.Path, "helper-path", opts.Helper.Path, "path to local kube-ssh-helper binary for runtime injection")
	f.StringVar(&opts.Helper.RemoteDir, "helper-remote-dir", opts.Helper.RemoteDir, "remote writable directory used for helper injection")
	f.StringArrayVar(&opts.Extension.ExtensionRoots, "extension-root", opts.Extension.ExtensionRoots, "container extension root directory; repeatable, searched in order")
	f.StringArrayVar(&opts.Extension.EnvOverrides, "extension-env-override", opts.Extension.EnvOverrides, "environment variable an extension may inject into a session; repeatable")
	f.IntVar(&opts.Extension.MaxOutboundStreams, "extension-max-outbound-streams", opts.Extension.MaxOutboundStreams, "maximum concurrent extension-initiated channels per SSH connection")
	f.DurationVar(&opts.Extension.StartTimeout, "extension-start-timeout", opts.Extension.StartTimeout, "timeout for starting an extension and completing its handshake")
	f.DurationVar(&opts.Extension.GracePeriod, "extension-grace-period", opts.Extension.GracePeriod, "time between SIGTERM and SIGKILL for an extension process group")
	f.BoolVar(&opts.AccessPolicy.Enabled, "access-policy-enabled", opts.AccessPolicy.Enabled, "enable Access CRD authentication, target resolution, and authorization")
	f.StringVar(&opts.AccessPolicy.Namespace, "access-policy-namespace", opts.AccessPolicy.Namespace, "namespace to watch for Access CRDs; empty watches all namespaces")
	f.StringArrayVar(&opts.Authentication.Methods, "authentication-method", opts.Authentication.Methods, "enabled SSH authentication method: publickey or password; repeatable, defaults to both")
	f.BoolVar(&opts.Authentication.Anonymous, "authentication-anonymous", opts.Authentication.Anonymous, "accept credentials for enabled SSH authentication methods as anonymous")
	f.StringVar(&opts.Authentication.Webhook.Server, "authentication-webhook-server", opts.Authentication.Webhook.Server, "authentication webhook URL")
	f.StringVar(&opts.Authentication.Webhook.ProxyURL, "authentication-webhook-proxy-url", opts.Authentication.Webhook.ProxyURL, "authentication webhook proxy URL")
	f.StringVar(&opts.Authentication.Webhook.Token, "authentication-webhook-token", opts.Authentication.Webhook.Token, "authentication webhook bearer token")
	f.StringVar(&opts.Authentication.Webhook.Username, "authentication-webhook-username", opts.Authentication.Webhook.Username, "authentication webhook basic auth username")
	f.StringVar(&opts.Authentication.Webhook.Password, "authentication-webhook-password", opts.Authentication.Webhook.Password, "authentication webhook basic auth password")
	f.StringVar(&opts.Authentication.Webhook.CAFile, "authentication-webhook-ca-file", opts.Authentication.Webhook.CAFile, "authentication webhook CA file")
	f.StringVar(&opts.Authentication.Webhook.CertFile, "authentication-webhook-cert-file", opts.Authentication.Webhook.CertFile, "authentication webhook client certificate file")
	f.StringVar(&opts.Authentication.Webhook.KeyFile, "authentication-webhook-key-file", opts.Authentication.Webhook.KeyFile, "authentication webhook client key file")
	f.BoolVar(&opts.Authentication.Webhook.InsecureSkipTLSVerify, "authentication-webhook-insecure-skip-tls-verify", opts.Authentication.Webhook.InsecureSkipTLSVerify, "skip authentication webhook TLS verification")
	f.DurationVar(&opts.Authentication.Webhook.Timeout, "authentication-webhook-timeout", opts.Authentication.Webhook.Timeout, "authentication webhook request timeout")
	f.BoolVar(&opts.Authorization.AllowAll, "authorization-allow-all", opts.Authorization.AllowAll, "allow every authorized SSH operation")
	f.BoolVar(&opts.Authorization.KubernetesSAR, "authorization-kubernetes-sar", opts.Authorization.KubernetesSAR, "authorize SSH operations with Kubernetes SubjectAccessReview")
	f.StringVar(&opts.Authorization.Webhook.Server, "authorization-webhook-server", opts.Authorization.Webhook.Server, "authorization webhook URL")
	f.StringVar(&opts.Authorization.Webhook.ProxyURL, "authorization-webhook-proxy-url", opts.Authorization.Webhook.ProxyURL, "authorization webhook proxy URL")
	f.StringVar(&opts.Authorization.Webhook.Token, "authorization-webhook-token", opts.Authorization.Webhook.Token, "authorization webhook bearer token")
	f.StringVar(&opts.Authorization.Webhook.Username, "authorization-webhook-username", opts.Authorization.Webhook.Username, "authorization webhook basic auth username")
	f.StringVar(&opts.Authorization.Webhook.Password, "authorization-webhook-password", opts.Authorization.Webhook.Password, "authorization webhook basic auth password")
	f.StringVar(&opts.Authorization.Webhook.CAFile, "authorization-webhook-ca-file", opts.Authorization.Webhook.CAFile, "authorization webhook CA file")
	f.StringVar(&opts.Authorization.Webhook.CertFile, "authorization-webhook-cert-file", opts.Authorization.Webhook.CertFile, "authorization webhook client certificate file")
	f.StringVar(&opts.Authorization.Webhook.KeyFile, "authorization-webhook-key-file", opts.Authorization.Webhook.KeyFile, "authorization webhook client key file")
	f.BoolVar(&opts.Authorization.Webhook.InsecureSkipTLSVerify, "authorization-webhook-insecure-skip-tls-verify", opts.Authorization.Webhook.InsecureSkipTLSVerify, "skip authorization webhook TLS verification")
	f.DurationVar(&opts.Authorization.Webhook.Timeout, "authorization-webhook-timeout", opts.Authorization.Webhook.Timeout, "authorization webhook request timeout")
	f.StringArrayVar(&authorizedKeys, "authorized-key", nil, "authorized key mapping, format subject=authorized_keys-line")
	f.StringArrayVar(&passwords, "authentication-password", nil, "password authentication mapping, format subject=password")

	cmd.AddCommand(newVersionCmd())
	return cmd
}

func logEffectiveConfig(flags *pflag.FlagSet) {
	attrs := make([]any, 0, flags.NFlag()*2)
	flags.VisitAll(func(flag *pflag.Flag) {
		attrs = append(attrs, slog.String(flag.Name, printableFlagValue(flag)))
	})
	slog.Info("effective configuration", attrs...)
}

func printableFlagValue(flag *pflag.Flag) string {
	name := strings.ToLower(flag.Name)
	if name == "authorized-key" || name == "authentication-password" {
		if slice, ok := flag.Value.(pflag.SliceValue); ok {
			return fmt.Sprintf("<redacted:%d entries>", len(slice.GetSlice()))
		}
		return "<redacted>"
	}
	if strings.Contains(name, "password") || strings.HasSuffix(name, "token") {
		if flag.Value.String() == "" {
			return ""
		}
		return "<redacted>"
	}
	return flag.Value.String()
}

func parseAuthorizedKeys(values []string) ([]authn.AuthorizedKeyEntry, error) {
	entries := make([]authn.AuthorizedKeyEntry, 0, len(values))
	for _, value := range values {
		entry, err := authn.ParseAuthorizedKeyEntry(value)
		if err != nil {
			return nil, err
		}
		entries = append(entries, entry)
	}
	return entries, nil
}

func parsePasswords(values []string) ([]authn.PasswordEntry, error) {
	entries := make([]authn.PasswordEntry, 0, len(values))
	for _, value := range values {
		entry, err := authn.ParsePasswordEntry(value)
		if err != nil {
			return nil, err
		}
		entries = append(entries, entry)
	}
	return entries, nil
}

func newVersionCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "version",
		Short: "Show version information",
		RunE: func(cmd *cobra.Command, _ []string) error {
			cmd.Println(version.Get().
				String())
			return nil
		},
	}
}
