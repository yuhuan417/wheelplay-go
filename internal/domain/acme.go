package domain

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/go-acme/lego/v4/certcrypto"
	"github.com/go-acme/lego/v4/certificate"
	"github.com/go-acme/lego/v4/challenge/dns01"
	"github.com/go-acme/lego/v4/lego"
	"github.com/go-acme/lego/v4/registration"
)

// ACME directories (AcmeDns01Client.kt).
const (
	ProductionDirectory = "https://acme-v02.api.letsencrypt.org/directory"
	StagingDirectory    = "https://acme-staging-v02.api.letsencrypt.org/directory"
)

// Renewal scheduling constants (OwnDomainManager.kt).
const (
	RenewBefore   = 30 * 24 * time.Hour // renew when ≤30 days remain
	CheckInterval = 6 * time.Hour       // normal re-check cadence
	RecordRefresh = 6 * time.Hour       // A-record freshness window
	Debounce      = 30 * time.Second
	InternetWait  = 60 * time.Second
	MaxFailures   = 20
)

// issueCertificate wires lego: DNSPod DNS-01 provider, EC P-256 account and
// certificate keys, single-domain order.
func issueCertificate(cfg OwnDomainConfig, directory string, httpClient *http.Client, txtWait time.Duration) ([]byte, []byte, error) {
	domainName := cfg.Domain()
	if strings.TrimSpace(domainName) == "" {
		return nil, nil, fmt.Errorf("域名未配置")
	}
	if strings.TrimSpace(cfg.SecretID) == "" || strings.TrimSpace(cfg.SecretKey) == "" {
		return nil, nil, fmt.Errorf("DNSPod API 密钥未配置")
	}
	accountKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	user := &acmeUser{email: cfg.Email, key: accountKey}

	legoCfg := lego.NewConfig(user)
	legoCfg.CADirURL = directory
	legoCfg.Certificate.KeyType = certcrypto.EC256
	client, err := lego.NewClient(legoCfg)
	if err != nil {
		return nil, nil, fmt.Errorf("ACME 客户端初始化失败: %w", err)
	}

	provider := &dnspodProvider{cfg: cfg, client: httpClient, propagation: txtWait}
	// Propagation checks must not depend on the board's own resolver (in AP
	// mode the upstream DNS arrives over the Bluetooth tether): use public
	// recursive nameservers routed via the BNEP default route.
	if err := client.Challenge.SetDNS01Provider(provider,
		dns01.AddRecursiveNameservers([]string{"223.5.5.5:53", "119.29.29.29:53", "1.1.1.1:53", "8.8.8.8:53"}),
	); err != nil {
		return nil, nil, fmt.Errorf("DNS-01 provider 安装失败: %w", err)
	}

	reg, err := client.Registration.Register(registration.RegisterOptions{TermsOfServiceAgreed: true})
	if err != nil {
		return nil, nil, fmt.Errorf("ACME 账户注册失败: %w", err)
	}
	user.reg = reg

	request := certificate.ObtainRequest{
		Domains: []string{domainName},
		Bundle:  true,
	}
	certs, err := client.Certificate.Obtain(request)
	if err != nil {
		return nil, nil, fmt.Errorf("证书签发失败: %w", err)
	}
	return certs.Certificate, certs.PrivateKey, nil
}

// IssueCertificate runs the ACME DNS-01 flow for one DNSPod-managed domain and
// returns the PEM chain and key.
func IssueCertificate(cfg OwnDomainConfig, directory string, httpClient *http.Client) (chainPEM, keyPEM []byte, err error) {
	return issueCertificate(cfg, directory, httpClient, 0)
}

// acmeUser adapts an EC key to the lego registration interface.
type acmeUser struct {
	email string
	key   *ecdsa.PrivateKey
	reg   *registration.Resource
}

func (u *acmeUser) GetEmail() string                        { return u.email }
func (u *acmeUser) GetRegistration() *registration.Resource { return u.reg }
func (u *acmeUser) GetPrivateKey() crypto.PrivateKey        { return u.key }

// CertificateValid reports whether the stored chain covers the domain and has
// more than 30 days left (OwnDomainManager certificate check).
func CertificateValid(chainPEM []byte, domainName string, now time.Time) (time.Time, bool) {
	block := pemDecodeFirst(chainPEM)
	if block == nil {
		return time.Time{}, false
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return time.Time{}, false
	}
	if now.Add(RenewBefore).After(cert.NotAfter) {
		return cert.NotAfter, false
	}
	if err := cert.VerifyHostname(domainName); err != nil {
		return cert.NotAfter, false
	}
	return cert.NotAfter, true
}

func pemDecodeFirst(data []byte) *pem.Block {
	for {
		block, rest := pem.Decode(data)
		if block == nil {
			return nil
		}
		if block.Type == "CERTIFICATE" {
			return block
		}
		data = rest
	}
}

// interface guards.
var (
	_ crypto.Signer = (*ecdsa.PrivateKey)(nil)
	_               = registration.RegisterOptions{}
)
