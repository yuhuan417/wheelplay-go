package domain

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestUpdateAddressParsesOK(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("token") == "" {
			t.Error("token missing")
		}
		if r.URL.Query().Get("domains") != "mybox" {
			t.Errorf("domains: %s", r.URL.Query().Get("domains"))
		}
		if r.URL.Query().Get("ip") != "100.96.0.1" {
			t.Errorf("ip: %s", r.URL.Query().Get("ip"))
		}
		_, _ = w.Write([]byte("OK\n100.96.0.1\n"))
	}))
	defer server.Close()
	saved := DuckDNSBase
	DuckDNSBase = server.URL
	defer func() { DuckDNSBase = saved }()

	result := UpdateAddress(&http.Client{}, "mybox", "secret-token", "100.96.0.1")
	if !result.OK {
		t.Fatalf("expected OK: %+v", result)
	}
}

func TestUpdateAddressKO(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("KO\n"))
	}))
	defer server.Close()
	saved := DuckDNSBase
	DuckDNSBase = server.URL
	defer func() { DuckDNSBase = saved }()

	result := UpdateAddress(&http.Client{}, "mybox", "token", "1.2.3.4")
	if result.OK {
		t.Fatal("KO must not be OK")
	}
}

func TestOwnDomainConfigValidation(t *testing.T) {
	valid := OwnDomainConfig{Enabled: true, Subdomain: "my-box", Token: "abcdefghijklmnop", Email: "a@b.co"}
	if err := valid.Validate(); err != nil {
		t.Fatalf("valid config rejected: %v", err)
	}
	if valid.Domain() != "my-box.duckdns.org" {
		t.Fatalf("domain: %s", valid.Domain())
	}
	invalid := []OwnDomainConfig{
		{Enabled: true, Subdomain: "-bad", Token: "abcdefghijklmnop"},
		{Enabled: true, Subdomain: "ok", Token: "short"},
		{Enabled: true, Subdomain: "ok", Token: "abcdefghijklmnop", Email: "not-an-email"},
	}
	for i, cfg := range invalid {
		if err := cfg.Validate(); err == nil {
			t.Fatalf("case %d must fail", i)
		}
	}
}

func TestCertificateValid(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	makeCert := func(notAfter time.Time, dnsName string) []byte {
		tmpl := &x509.Certificate{
			SerialNumber: big.NewInt(1),
			Subject:      pkix.Name{CommonName: dnsName},
			DNSNames:     []string{dnsName},
			NotBefore:    time.Now().Add(-time.Hour),
			NotAfter:     notAfter,
		}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
		if err != nil {
			t.Fatal(err)
		}
		return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	}
	fresh := makeCert(time.Now().AddDate(0, 0, 60), "box.duckdns.org")
	if _, ok := CertificateValid(fresh, "box.duckdns.org", time.Now()); !ok {
		t.Fatal("fresh certificate must be valid")
	}
	if _, ok := CertificateValid(fresh, "other.duckdns.org", time.Now()); ok {
		t.Fatal("wrong hostname must fail")
	}
	expiring := makeCert(time.Now().AddDate(0, 0, 10), "box.duckdns.org")
	if _, ok := CertificateValid(expiring, "box.duckdns.org", time.Now()); ok {
		t.Fatal("≤30 days must trigger renewal")
	}
}

func TestManagerBackoffSchedule(t *testing.T) {
	dir := t.TempDir()
	manager := NewManager(dir, OwnDomainConfig{Enabled: true, Subdomain: "box", Token: "abcdefghijklmnop"})
	// Fail twice through runOnce: the record update fails (no network).
	manager.runOnce(false)
	first := manager.State()
	if first.Phase != "失败" {
		t.Fatalf("phase: %+v", first)
	}
	manager.mu.Lock()
	firstNext := manager.nextCheckAt
	manager.mu.Unlock()
	manager.runOnce(false)
	manager.mu.Lock()
	secondNext := manager.nextCheckAt
	manager.mu.Unlock()
	if !secondNext.After(firstNext) {
		t.Fatalf("backoff must grow: %v → %v", firstNext, secondNext)
	}
	// 2 min then 4 min delays.
	delay1 := time.Until(firstNext)
	if delay1 > 3*time.Minute {
		t.Fatalf("first delay too long: %v", delay1)
	}
}

func TestRecordFreshness(t *testing.T) {
	dir := t.TempDir()
	manager := NewManager(dir, OwnDomainConfig{Enabled: true, Subdomain: "box", Token: "abcdefghijklmnop"})
	// With no shared address configured, the run fails on the address.
	manager.runOnce(false)
	if manager.State().LastError == "" {
		t.Fatal("expected an address error")
	}
}
