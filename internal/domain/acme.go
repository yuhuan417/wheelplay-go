package domain

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"strings"
	"time"

	"github.com/go-acme/lego/v4/certcrypto"
	"github.com/go-acme/lego/v4/certificate"
	"github.com/go-acme/lego/v4/challenge/dns01"
	"github.com/go-acme/lego/v4/lego"
	"github.com/go-acme/lego/v4/providers/dns/duckdns"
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
	RetryMin      = 2 * time.Minute
	RetryMax      = 30 * time.Minute
	RecordRefresh = 6 * time.Hour // A-record freshness window
	Debounce      = 30 * time.Second
	InternetWait  = 60 * time.Second
	MaxFailures   = 20
)

// issueCertificate wires lego: DuckDNS DNS-01 provider, EC P-256 account and
// certificate keys, single-domain order.
func issueCertificate(ctx context.Context, directory, email, domainName, token string, txtWait time.Duration) ([]byte, []byte, error) {
	if strings.TrimSpace(domainName) == "" {
		return nil, nil, fmt.Errorf("域名未配置")
	}
	if strings.TrimSpace(token) == "" {
		return nil, nil, fmt.Errorf("DuckDNS token 未配置")
	}
	accountKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	user := &acmeUser{email: email, key: accountKey}

	cfg := lego.NewConfig(user)
	cfg.CADirURL = directory
	cfg.Certificate.KeyType = certcrypto.EC256
	client, err := lego.NewClient(cfg)
	if err != nil {
		return nil, nil, fmt.Errorf("ACME 客户端初始化失败: %w", err)
	}

	providerCfg := duckdns.NewDefaultConfig()
	providerCfg.Token = token
	if txtWait > 0 {
		providerCfg.PropagationTimeout = txtWait
	}
	provider, err := duckdns.NewDNSProviderConfig(providerCfg)
	if err != nil {
		return nil, nil, fmt.Errorf("DuckDNS provider 初始化失败: %w", err)
	}
	// Propagation checks must not depend on the board's own resolver (in AP
	// mode the upstream DNS arrives over the Bluetooth tether): use public
	// recursive nameservers routed via the BNEP default route.
	if err := client.Challenge.SetDNS01Provider(provider,
		dns01.AddRecursiveNameservers([]string{"1.1.1.1:53", "8.8.8.8:53"}),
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
	_ = ctx // lego v4's Obtain is synchronous; ctx kept for the interface
	return certs.Certificate, certs.PrivateKey, nil
}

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
