package nodeclient

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
)

const (
	// AuthModeOIDC authenticates the gateway with an OIDC bearer token.
	AuthModeOIDC = "oidc"
	// AuthModeKubernetes authenticates with in-cluster ServiceAccount JWKS defaults.
	AuthModeKubernetes = "kubernetes"
	// AuthModeSigned authenticates the gateway with Ed25519 request signatures.
	AuthModeSigned = "signed"

	// AuthScope binds a signed request to the node data plane.
	AuthScope = "kube-ssh-node"

	// SignedAuthScheme is the Authorization scheme used by signed requests.
	SignedAuthScheme = "KubeSSH-Signature"

	// DefaultOIDCAudience is the audience required on gateway tokens.
	DefaultOIDCAudience = "kube-ssh-node"
	// DefaultKubernetesJWKSURL is the in-cluster service account JWKS endpoint.
	DefaultKubernetesJWKSURL = "https://kubernetes.default.svc/openid/v1/jwks"
	// DefaultKubernetesCAFile is the in-cluster service account CA bundle.
	DefaultKubernetesCAFile = "/var/run/secrets/kubernetes.io/serviceaccount/ca.crt"
	// DefaultKubernetesJWKSTokenFile authenticates in-cluster JWKS requests.
	DefaultKubernetesJWKSTokenFile = "/var/run/secrets/kubernetes.io/serviceaccount/token"
	// DefaultNodeTokenFile is the gateway's projected node authentication token.
	DefaultNodeTokenFile = "/var/run/secrets/kube-ssh/node-auth/token"
	// DefaultSignedPrivateKeyFile is the gateway's Ed25519 signing key.
	DefaultSignedPrivateKeyFile = "/etc/kube-ssh/node-auth/private.pem"
	// DefaultSignedPublicKeyFile holds the node's accepted Ed25519 public keys.
	DefaultSignedPublicKeyFile = "/etc/kube-ssh/node-auth/public.pem"
)

// AuthOptions selects how the gateway proves its identity to kube-ssh-node.
type AuthOptions struct {
	// Mode selects the authentication mode: kubernetes, oidc, or signed.
	Mode string `json:"mode,omitempty"`
	// OIDC holds token-based authentication settings for oidc and kubernetes modes.
	OIDC OIDCAuthOptions `json:"oidc,omitzero"`
	// Signed holds Ed25519 request-signing settings for signed mode.
	Signed SignedAuthOptions `json:"signed,omitzero"`
}

// OIDCAuthOptions configures OIDC token validation and acquisition.
type OIDCAuthOptions struct {
	// Issuer is the expected OIDC token issuer URL.
	Issuer string `json:"issuer,omitempty"`
	// Audience is the required OIDC token audience.
	Audience string `json:"audience,omitempty"`
	// Subject is the required OIDC token subject.
	Subject string `json:"subject,omitempty"`
	// JWKSURL overrides OIDC discovery with a direct JWKS endpoint URL.
	JWKSURL string `json:"jwksURL,omitempty"`
	// CAFile is the PEM CA bundle verifying OIDC discovery and JWKS requests.
	CAFile string `json:"caFile,omitempty"`
	// TokenFile is the bearer token file presented by the gateway.
	TokenFile string `json:"tokenFile,omitempty"`
	// JWKSTokenFile is the bearer token file authenticating node JWKS fetches.
	JWKSTokenFile string `json:"jwksTokenFile,omitempty"`
}

// SignedAuthOptions configures Ed25519 request signing.
type SignedAuthOptions struct {
	// KeyID identifies the Ed25519 signing key in the Authorization header.
	KeyID string `json:"keyID,omitempty"`
	// PrivateKeyFile is the PKCS#8 Ed25519 private key PEM file used by the gateway.
	PrivateKeyFile string `json:"privateKeyFile,omitempty"`
	// PublicKeyFile is the PKIX Ed25519 public key PEM file verified by the node.
	PublicKeyFile string `json:"publicKeyFile,omitempty"`
}

func (o AuthOptions) normalize() AuthOptions {
	if o.Mode == "" {
		o.Mode = AuthModeKubernetes
	}
	switch o.Mode {
	case AuthModeOIDC, AuthModeKubernetes:
		if o.OIDC.Audience == "" {
			o.OIDC.Audience = DefaultOIDCAudience
		}
		if o.OIDC.TokenFile == "" {
			o.OIDC.TokenFile = DefaultNodeTokenFile
		}
		if o.Mode == AuthModeKubernetes {
			if o.OIDC.Issuer == "" && o.OIDC.JWKSURL == "" {
				o.OIDC.JWKSURL = DefaultKubernetesJWKSURL
			}
			if o.OIDC.JWKSURL == "" || o.OIDC.JWKSURL == DefaultKubernetesJWKSURL {
				if o.OIDC.CAFile == "" {
					o.OIDC.CAFile = DefaultKubernetesCAFile
				}
				if o.OIDC.JWKSTokenFile == "" {
					o.OIDC.JWKSTokenFile = DefaultKubernetesJWKSTokenFile
				}
			}
		}
	case AuthModeSigned:
		if o.Signed.PrivateKeyFile == "" {
			o.Signed.PrivateKeyFile = DefaultSignedPrivateKeyFile
		}
		if o.Signed.PublicKeyFile == "" {
			o.Signed.PublicKeyFile = DefaultSignedPublicKeyFile
		}
	}
	return o
}

// WithDefaults returns a copy with the selected mode's defaults applied.
func (o AuthOptions) WithDefaults() AuthOptions {
	return o.normalize()
}

// OIDCSettings returns the effective OIDC settings for the selected mode.
func (o AuthOptions) OIDCSettings() OIDCAuthOptions {
	return o.normalize().OIDC
}

// ValidateGateway checks the options needed by the gateway client.
func (o AuthOptions) ValidateGateway() error {
	o = o.normalize()
	switch o.Mode {
	case AuthModeOIDC, AuthModeKubernetes:
		if o.OIDC.Audience == "" {
			return errors.New("node auth OIDC audience is required")
		}
		if o.OIDC.TokenFile == "" {
			return errors.New("node auth OIDC token file is required")
		}
	case AuthModeSigned:
		if o.Signed.PrivateKeyFile == "" {
			return errors.New("node auth signed private key file is required")
		}
	default:
		return fmt.Errorf("node auth mode %q is invalid; use oidc, kubernetes, or signed", o.Mode)
	}
	return nil
}

// ValidateNode checks the options needed by the node verifier.
func (o AuthOptions) ValidateNode() error {
	o = o.normalize()
	switch o.Mode {
	case AuthModeOIDC, AuthModeKubernetes:
		if o.OIDC.Audience == "" {
			return errors.New("node auth OIDC audience is required")
		}
		if o.OIDC.Subject == "" {
			return errors.New("node auth OIDC subject is required")
		}
		if o.OIDC.Issuer == "" && o.OIDC.JWKSURL == "" {
			return errors.New("node auth OIDC issuer or JWKS URL is required")
		}
	case AuthModeSigned:
		if o.Signed.PublicKeyFile == "" {
			return errors.New("node auth signed public key file is required")
		}
	default:
		return fmt.Errorf("node auth mode %q is invalid; use oidc, kubernetes, or signed", o.Mode)
	}
	return nil
}

// SignedRequestString builds the canonical message covered by a signature.
func SignedRequestString(method, requestURI, keyID, timestamp, nonce string) string {
	return strings.Join([]string{strings.ToUpper(method), requestURI, keyID, timestamp, nonce, AuthScope}, "\n")
}

// SigningKeyID derives the key identifier published in signed requests.
func SigningKeyID(publicKey ed25519.PublicKey) string {
	sum := sha256.Sum256(publicKey)
	return base64.RawURLEncoding.EncodeToString(sum[:16])
}

// SignedCredentials holds the parsed parameters of a signed request header.
type SignedCredentials struct {
	// KeyID selects the signing key.
	KeyID string
	// Timestamp is the Unix second covered by the signature.
	Timestamp string
	// Nonce makes the signature single-use.
	Nonce string
	// Signature is the base64url Ed25519 signature.
	Signature string
}

// ParseSignedAuthorization parses a KubeSSH-Signature Authorization header.
func ParseSignedAuthorization(value string) (SignedCredentials, error) {
	scheme, arguments, ok := strings.Cut(strings.TrimSpace(value), " ")
	if !ok || !strings.EqualFold(scheme, SignedAuthScheme) {
		return SignedCredentials{}, fmt.Errorf("authorization header does not use %s", SignedAuthScheme)
	}
	var credentials SignedCredentials
	for argument := range strings.SplitSeq(arguments, ",") {
		name, raw, ok := strings.Cut(strings.TrimSpace(argument), "=")
		if !ok {
			return SignedCredentials{}, errors.New("malformed signed authorization parameter")
		}
		value := strings.Trim(strings.TrimSpace(raw), "\"")
		switch strings.TrimSpace(name) {
		case "keyid":
			credentials.KeyID = value
		case "ts":
			credentials.Timestamp = value
		case "nonce":
			credentials.Nonce = value
		case "sig":
			credentials.Signature = value
		default:
			return SignedCredentials{}, fmt.Errorf("unknown signed authorization parameter %q", name)
		}
	}
	if credentials.KeyID == "" || credentials.Timestamp == "" || credentials.Nonce == "" || credentials.Signature == "" {
		return SignedCredentials{}, errors.New("signed authorization requires keyid, ts, nonce, and sig")
	}
	return credentials, nil
}
