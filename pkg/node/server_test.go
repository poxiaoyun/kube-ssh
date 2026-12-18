package node

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestLoadServerTLSReloadsServingCertificate(t *testing.T) {
	dir := t.TempDir()
	certFile := filepath.Join(dir, "tls.crt")
	keyFile := filepath.Join(dir, "tls.key")
	writeTLSFiles(t, certFile, keyFile, 1)

	tlsConfig, runtime, err := loadServerTLS(Options{TLSCertFile: certFile, TLSKeyFile: keyFile})
	if err != nil {
		t.Fatalf("loadServerTLS() error = %v", err)
	}
	before := currentTLSConfig(t, tlsConfig)
	beforeCertificate := before.Certificates[0].Certificate[0]

	go runtime.Run(t.Context())
	writeTLSFiles(t, certFile, keyFile, 2)

	after := waitForTLSReload(t, tlsConfig, beforeCertificate)
	if bytes.Equal(after.Certificates[0].Certificate[0], beforeCertificate) {
		t.Fatal("serving certificate was not reloaded")
	}
}

func TestLoadServerTLSRequiresCertificateAndKey(t *testing.T) {
	if _, _, err := loadServerTLS(Options{}); err == nil {
		t.Fatal("loadServerTLS() error = nil")
	}
	if _, _, err := loadServerTLS(Options{TLSCertFile: "tls.crt"}); err == nil {
		t.Fatal("loadServerTLS() accepted a missing key")
	}
}

func currentTLSConfig(t *testing.T, config *tls.Config) *tls.Config {
	t.Helper()
	current, err := config.GetConfigForClient(&tls.ClientHelloInfo{ServerName: "kube-ssh-node"})
	if err != nil {
		t.Fatalf("GetConfigForClient() error = %v", err)
	}
	if len(current.Certificates) != 1 {
		t.Fatalf("TLS certificates = %d, want 1", len(current.Certificates))
	}
	if current.ClientAuth != tls.NoClientCert {
		t.Fatalf("ClientAuth = %v, want NoClientCert", current.ClientAuth)
	}
	return current
}

func waitForTLSReload(t *testing.T, config *tls.Config, oldCertificate []byte) *tls.Config {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		current := currentTLSConfig(t, config)
		if !bytes.Equal(current.Certificates[0].Certificate[0], oldCertificate) {
			return current
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("timed out waiting for TLS files to reload")
	return nil
}

func writeTLSFiles(t *testing.T, certFile, keyFile string, generation int64) {
	t.Helper()
	now := time.Now()
	publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber:          big.NewInt(generation),
		Subject:               pkix.Name{CommonName: "kube-ssh-node"},
		DNSNames:              []string{"kube-ssh-node"},
		NotBefore:             now.Add(-time.Minute),
		NotAfter:              now.Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	certificate, err := x509.CreateCertificate(rand.Reader, template, template, publicKey, privateKey)
	if err != nil {
		t.Fatal(err)
	}
	encodedKey, err := x509.MarshalPKCS8PrivateKey(privateKey)
	if err != nil {
		t.Fatal(err)
	}
	writePEMFile(t, certFile, "CERTIFICATE", certificate, 0o644)
	writePEMFile(t, keyFile, "PRIVATE KEY", encodedKey, 0o600)
}

func writePEMFile(t *testing.T, name, blockType string, data []byte, mode os.FileMode) {
	t.Helper()
	contents := pem.EncodeToMemory(&pem.Block{Type: blockType, Bytes: data})
	if err := os.WriteFile(name, contents, mode); err != nil {
		t.Fatal(err)
	}
}

func TestRoleValidationAndRouteGating(t *testing.T) {
	disable := false
	if err := validateOptions(Options{EnableCRI: &disable, EnableHost: false}); err == nil {
		t.Fatal("validateOptions() accepted both CRI and host disabled")
	}
	if err := validateOptions(Options{EnableCRI: &disable, EnableHost: true, NodeName: ""}); err == nil {
		t.Fatal("validateOptions() accepted host mode without node name")
	}
}
