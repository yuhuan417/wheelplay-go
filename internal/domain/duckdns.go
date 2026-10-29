// Package domain implements the DuckDNS record updates and the Let's
// Encrypt certificate lifecycle (DuckDnsApi.kt, AcmeDns01Client.kt,
// OwnDomainManager.kt). ACME DNS-01 is delegated to github.com/go-acme/lego
// with its DuckDNS provider.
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
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/go-acme/lego/v4/registration"
)

// DuckDNSBase is the DuckDNS update endpoint (overridable in tests).
var DuckDNSBase = "https://www.duckdns.org/update"

// DuckDNSUpdateResult reports one update call.
type DuckDNSUpdateResult struct {
	OK     bool
	Body   string
	Status int
	Err    error
}

// UpdateDuckDNS performs one DuckDNS update call (A record / TXT / clear).
// The URL is never logged because it contains the token.
func UpdateDuckDNS(client *http.Client, params map[string]string) DuckDNSUpdateResult {
	if client == nil {
		client = &http.Client{Timeout: 30 * time.Second}
	}
	req, err := http.NewRequest(http.MethodGet, DuckDNSBase, nil)
	if err != nil {
		return DuckDNSUpdateResult{Err: err}
	}
	q := req.URL.Query()
	for k, v := range params {
		q.Set(k, v)
	}
	q.Set("verbose", "true")
	req.URL.RawQuery = q.Encode()
	req.Header.Set("Cache-Control", "no-cache")
	req.Header.Set("User-Agent", "WheelPlay-Go/1.0")

	resp, err := client.Do(req)
	if err != nil {
		return DuckDNSUpdateResult{Err: fmt.Errorf("无法通过 HTTPS 连接 DuckDNS（%v）", err)}
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
	text := strings.TrimSpace(string(body))
	firstLine := text
	if idx := strings.IndexByte(text, '\n'); idx >= 0 {
		firstLine = text[:idx]
	}
	ok := resp.StatusCode >= 200 && resp.StatusCode < 300 && strings.TrimSpace(firstLine) == "OK"
	return DuckDNSUpdateResult{OK: ok, Body: text, Status: resp.StatusCode}
}

// UpdateAddress refreshes the A record.
func UpdateAddress(client *http.Client, subdomain, token, address string) DuckDNSUpdateResult {
	return UpdateDuckDNS(client, map[string]string{
		"domains": subdomain,
		"token":   token,
		"ip":      address,
	})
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

// LoadOrCreateAccountKey loads the persisted account key or creates one.
func LoadOrCreateAccountKey(dir string) (*ecdsa.PrivateKey, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	path := filepath.Join(dir, "account-key.pem")
	data, err := os.ReadFile(path)
	if err == nil {
		block, _ := pem.Decode(data)
		if block != nil {
			if key, kerr := x509.ParseECPrivateKey(block.Bytes); kerr == nil {
				return key, nil
			}
		}
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	der, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return nil, err
	}
	if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der}), 0o600); err != nil {
		return nil, err
	}
	return key, nil
}

// IssueCertificate runs the ACME DNS-01 flow for one domain via DuckDNS and
// returns the PEM chain and key.
func IssueCertificate(directory, email, domain, token string, txtWait time.Duration) (chainPEM, keyPEM []byte, err error) {
	return issueCertificate(context.Background(), directory, email, domain, token, txtWait)
}
