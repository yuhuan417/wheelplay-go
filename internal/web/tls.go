package web

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// TLSEndpoint holds the HTTPS identity: a local CA plus a short-lived leaf
// (LanTls.kt). The fingerprint is the SHA-256 of the chain's last certificate
// — the root users must trust.
type TLSEndpoint struct {
	Certificate tls.Certificate
	Leaf        *x509.Certificate
	Root        *x509.Certificate
}

// FingerprintHex returns the uppercase colon-separated SHA-256 fingerprint
// of the chain's last certificate.
func (e *TLSEndpoint) FingerprintHex() string {
	if len(e.Certificate.Certificate) == 0 {
		return ""
	}
	lastDER := e.Certificate.Certificate[len(e.Certificate.Certificate)-1]
	sum := sha256.Sum256(lastDER)
	parts := make([]string, len(sum))
	for i, b := range sum {
		parts[i] = fmt.Sprintf("%02X", b)
	}
	return strings.Join(parts, ":")
}

// CertificatePEM returns the chain's last certificate in PEM form (what
// /certificate.crt downloads).
func (e *TLSEndpoint) CertificatePEM() []byte {
	if len(e.Certificate.Certificate) == 0 {
		return nil
	}
	lastDER := e.Certificate.Certificate[len(e.Certificate.Certificate)-1]
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: lastDER})
}

// CAStore manages the persisted local CA on disk.
type CAStore struct {
	dir string
}

// NewCAStore points the store at a directory (created on demand).
func NewCAStore(dir string) *CAStore { return &CAStore{dir: dir} }

func (s *CAStore) caKeyPath() string  { return filepath.Join(s.dir, "browser-audio-ca.key") }
func (s *CAStore) caCertPath() string { return filepath.Join(s.dir, "browser-audio-ca.crt") }

// LoadOrGenerateCA returns the persisted CA or creates one.
func (s *CAStore) LoadOrGenerateCA() (*rsa.PrivateKey, *x509.Certificate, error) {
	if err := os.MkdirAll(s.dir, 0o700); err != nil {
		return nil, nil, err
	}
	keyData, keyErr := os.ReadFile(s.caKeyPath())
	certData, certErr := os.ReadFile(s.caCertPath())
	if keyErr == nil && certErr == nil {
		key, err := parsePKCS1Key(keyData)
		cert, cerr := parseCertPEM(certData)
		if err == nil && cerr == nil {
			return key, cert, nil
		}
	}
	// Generate a fresh CA.
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return nil, nil, err
	}
	suffix := make([]byte, 4)
	if _, err := rand.Read(suffix); err != nil {
		return nil, nil, err
	}
	cn := fmt.Sprintf("WheelPlay Local CA %s", hex.EncodeToString(suffix))
	template := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: cn},
		NotBefore:             time.Now().Add(-300 * time.Second),
		NotAfter:              time.Now().AddDate(10, 0, 0),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		return nil, nil, err
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, nil, err
	}
	if err := writePrivateFile(s.caKeyPath(), pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)})); err != nil {
		return nil, nil, err
	}
	if err := writePrivateFile(s.caCertPath(), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})); err != nil {
		return nil, nil, err
	}
	return key, cert, nil
}

// NewLeaf issues a short-lived server certificate for the given addresses.
func (s *CAStore) NewLeaf(caKey *rsa.PrivateKey, caCert *x509.Certificate, addresses []string, hostnames ...string) (*TLSEndpoint, error) {
	leafKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return nil, err
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()),
		Subject:      pkix.Name{CommonName: "WheelPlay LAN"},
		NotBefore:    time.Now().Add(-300 * time.Second),
		NotAfter:     time.Now().AddDate(0, 0, 7),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	for _, addr := range addresses {
		if ip := net.ParseIP(addr); ip != nil {
			template.IPAddresses = append(template.IPAddresses, ip)
		}
	}
	template.DNSNames = []string{"localhost"}
	for _, hostname := range hostnames {
		if hostname != "" {
			template.DNSNames = append(template.DNSNames, hostname)
		}
	}
	der, err := x509.CreateCertificate(rand.Reader, template, caCert, &leafKey.PublicKey, caKey)
	if err != nil {
		return nil, err
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, err
	}
	endpoint := &TLSEndpoint{
		Leaf: leaf,
		Root: caCert,
		Certificate: tls.Certificate{
			Certificate: [][]byte{der, caCert.Raw},
			PrivateKey:  leafKey,
		},
	}
	return endpoint, nil
}

func parsePKCS1Key(data []byte) (*rsa.PrivateKey, error) {
	block, _ := pem.Decode(data)
	if block == nil {
		return nil, fmt.Errorf("tls: no PEM block in CA key")
	}
	return x509.ParsePKCS1PrivateKey(block.Bytes)
}

func parseCertPEM(data []byte) (*x509.Certificate, error) {
	block, _ := pem.Decode(data)
	if block == nil {
		return nil, fmt.Errorf("tls: no PEM block in CA cert")
	}
	return x509.ParseCertificate(block.Bytes)
}

func writePrivateFile(path string, data []byte) error {
	if err := os.WriteFile(path, data, 0o600); err != nil {
		return err
	}
	_ = os.Chmod(path, 0o600)
	return nil
}
