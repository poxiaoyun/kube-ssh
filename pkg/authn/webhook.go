package authn

import (
	"context"
	"fmt"
	"strings"

	"golang.org/x/crypto/ssh"
	webhookclient "xiaoshiai.cn/kube-ssh/pkg/webhook"
)

const (
	WebhookCredentialPassword  = "password"
	WebhookCredentialPublicKey = "publickey"
)

type WebhookAuthenticator struct {
	client *webhookclient.Client
}

func NewWebhookAuthenticator(opts webhookclient.Options) (*WebhookAuthenticator, error) {
	client, err := webhookclient.NewClient(opts)
	if err != nil {
		return nil, err
	}
	return &WebhookAuthenticator{client: client}, nil
}

type WebhookAuthenticateRequest struct {
	Type string `json:"type"`
	// SSHUser is the raw SSH login name, which kube-ssh uses only as a target
	// locator. A webhook must not derive identity from it.
	SSHUser string `json:"sshUser,omitempty"`

	Password  *WebhookPasswordCredential  `json:"password,omitempty"`
	PublicKey *WebhookPublicKeyCredential `json:"publicKey,omitempty"`
}

type WebhookPasswordCredential struct {
	Password string `json:"password,omitempty"`
}

type WebhookPublicKeyCredential struct {
	AuthorizedKey string `json:"authorizedKey,omitempty"`
	Fingerprint   string `json:"fingerprint,omitempty"`
}

type WebhookAuthenticateResponse struct {
	Authenticated bool     `json:"authenticated"`
	User          UserInfo `json:"user"`
	Method        string   `json:"method,omitempty"`
	Reason        string   `json:"reason,omitempty"`
	Error         string   `json:"error,omitempty"`
}

func (a *WebhookAuthenticator) AuthenticateBasic(ctx context.Context, locator, password string) (*AuthenticateInfo, error) {
	return a.authenticate(ctx, &WebhookAuthenticateRequest{
		Type:    WebhookCredentialPassword,
		SSHUser: locator,
		Password: &WebhookPasswordCredential{
			Password: password,
		},
	})
}

func (a *WebhookAuthenticator) AuthenticatePublicKey(ctx context.Context, locator string, pubkey ssh.PublicKey) (*AuthenticateInfo, error) {
	return a.authenticate(ctx, &WebhookAuthenticateRequest{
		Type:    WebhookCredentialPublicKey,
		SSHUser: locator,
		PublicKey: &WebhookPublicKeyCredential{
			AuthorizedKey: strings.TrimSpace(string(ssh.MarshalAuthorizedKey(pubkey))),
			Fingerprint:   ssh.FingerprintSHA256(pubkey),
		},
	})
}

func (a *WebhookAuthenticator) authenticate(ctx context.Context, req *WebhookAuthenticateRequest) (*AuthenticateInfo, error) {
	resp := &WebhookAuthenticateResponse{}
	if err := a.client.Post(ctx, req, resp); err != nil {
		return nil, err
	}
	if resp.Error != "" {
		return nil, fmt.Errorf("webhook authentication error: %s", resp.Error)
	}
	if !resp.Authenticated {
		if resp.Reason == "" {
			resp.Reason = "webhook authentication rejected"
		}
		return nil, fmt.Errorf("%s", resp.Reason)
	}
	if resp.User.Name == "" {
		return nil, fmt.Errorf("webhook authentication response requires user.name")
	}
	method, err := webhookMethod(resp.Method)
	if err != nil {
		return nil, err
	}
	return &AuthenticateInfo{
		User:   resp.User,
		Method: method,
	}, nil
}

// webhookMethod accepts the external identity provider's method name only in
// the webhook namespace. Built-in methods, especially access-*, describe how
// this gateway verified a credential and cannot be claimed by a response.
func webhookMethod(value string) (Method, error) {
	if value == "" {
		return MethodWebhook, nil
	}
	if value == string(MethodWebhook) || strings.HasPrefix(value, string(MethodWebhook)+"-") {
		return Method(value), nil
	}
	return "", fmt.Errorf("webhook authentication method %q is reserved", value)
}
