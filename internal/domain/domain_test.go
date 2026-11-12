package domain

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"strings"
	"testing"
	"time"
)

func TestOwnDomainConfigDerivesNames(t *testing.T) {
	sub := OwnDomainConfig{Zone: "example.com", Record: "Car"}
	if sub.Domain() != "car.example.com" {
		t.Fatalf("domain: %s", sub.Domain())
	}
	if sub.RecordHost() != "car" {
		t.Fatalf("record host: %s", sub.RecordHost())
	}
	if sub.ChallengeHost() != "_acme-challenge.car" {
		t.Fatalf("challenge host: %s", sub.ChallengeHost())
	}

	apex := OwnDomainConfig{Zone: "example.com"}
	if apex.Domain() != "example.com" {
		t.Fatalf("apex domain: %s", apex.Domain())
	}
	if apex.ChallengeHost() != "_acme-challenge" {
		t.Fatalf("apex challenge: %s", apex.ChallengeHost())
	}
	if apex.RecordHost() != "@" {
		t.Fatalf("apex record host: %s", apex.RecordHost())
	}
}

func TestEachFieldOnlyValidatesItself(t *testing.T) {
	partial := OwnDomainConfig{Zone: "example.com"}
	if err := partial.ZoneError(); err != nil {
		t.Fatalf("zone: %v", err)
	}
	if err := partial.RecordError(); err != nil {
		t.Fatalf("record: %v", err)
	}
	if err := partial.SecretIDError(); err != nil {
		t.Fatalf("secret id: %v", err)
	}
	if partial.MissingRequiredField() == "" {
		t.Fatal("a half-filled configuration must name what is missing")
	}
	if err := partial.Validate(); err != nil {
		t.Fatalf("disabled config must validate: %v", err)
	}

	enabled := partial
	enabled.Enabled = true
	if err := enabled.Validate(); err == nil {
		t.Fatal("enabling requires every field")
	}
}

func TestFieldFormats(t *testing.T) {
	config := OwnDomainConfig{
		Zone: "example.com", Record: "car", SecretID: "abcdefghijklmnop",
		SecretKey: "abcdefghijklmnop", Email: "driver@example.com",
	}
	if err := config.Validate(); err != nil {
		t.Fatalf("valid config rejected: %v", err)
	}
	badZone := OwnDomainConfig{Zone: "example"}
	if err := badZone.ZoneError(); err == nil {
		t.Fatal("short zone must fail")
	}
	badRecord := OwnDomainConfig{Record: "car_bay"}
	if err := badRecord.RecordError(); err == nil {
		t.Fatal("bad record must fail")
	}
	badID := OwnDomainConfig{SecretID: "short"}
	if err := badID.SecretIDError(); err == nil {
		t.Fatal("short secret id must fail")
	}
	badKey := OwnDomainConfig{SecretKey: "short"}
	if err := badKey.SecretKeyError(); err == nil {
		t.Fatal("short secret key must fail")
	}
	badEmail := OwnDomainConfig{Email: "not-an-email"}
	if err := badEmail.EmailError(); err == nil {
		t.Fatal("bad email must fail")
	}
	partial := OwnDomainConfig{Zone: "example.com"}
	if got := partial.MissingRequiredField(); !strings.Contains(got, "SecretId") {
		t.Fatalf("missing field: %q", got)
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
	fresh := makeCert(time.Now().AddDate(0, 0, 60), "car.example.com")
	if _, ok := CertificateValid(fresh, "car.example.com", time.Now()); !ok {
		t.Fatal("fresh certificate must be valid")
	}
	if _, ok := CertificateValid(fresh, "other.example.com", time.Now()); ok {
		t.Fatal("wrong hostname must fail")
	}
	expiring := makeCert(time.Now().AddDate(0, 0, 10), "car.example.com")
	if _, ok := CertificateValid(expiring, "car.example.com", time.Now()); ok {
		t.Fatal("≤30 days must trigger renewal")
	}
}

func TestManagerFirstRetryIsOneMinute(t *testing.T) {
	endpoint := failingDnspod(t)
	saved := TencentCloudEndpoint
	TencentCloudEndpoint = endpoint
	defer func() { TencentCloudEndpoint = saved }()

	manager := NewManager(t.TempDir(), OwnDomainConfig{
		Enabled: true, Zone: "example.com", Record: "car",
		SecretID: "abcdefghijklmnop", SecretKey: "abcdefghijklmnop",
	})
	manager.SharedAddress = func() string { return "6.6.6.6" }
	manager.runOnce(false)
	state := manager.State()
	if state.Phase != "失败" {
		t.Fatalf("phase: %+v", state)
	}
	manager.mu.Lock()
	delay := time.Until(manager.nextCheckAt)
	manager.mu.Unlock()
	if delay > 62*time.Second || delay < 55*time.Second {
		t.Fatalf("first retry must be ~60 s, is %v", delay)
	}
}

func TestManagerRequiresAnAddress(t *testing.T) {
	manager := NewManager(t.TempDir(), OwnDomainConfig{
		Enabled: true, Zone: "example.com", Record: "car",
		SecretID: "abcdefghijklmnop", SecretKey: "abcdefghijklmnop",
	})
	manager.runOnce(false)
	if !strings.Contains(manager.State().LastError, "访问地址") {
		t.Fatalf("error: %q", manager.State().LastError)
	}
}

func TestRetryLadders(t *testing.T) {
	transient := []time.Duration{60 * time.Second, 120 * time.Second, 300 * time.Second, 600 * time.Second}
	for i, want := range transient {
		if got := RetryDelay(i+1, true); got != want {
			t.Fatalf("transient %d: %v, want %v", i+1, got, want)
		}
	}
	if got := RetryDelay(9, true); got != RetryTransientMax {
		t.Fatalf("transient cap: %v", got)
	}
	hard := []time.Duration{60 * time.Second, 300 * time.Second, 900 * time.Second, 1800 * time.Second}
	for i, want := range hard {
		if got := RetryDelay(i+1, false); got != want {
			t.Fatalf("hard %d: %v, want %v", i+1, got, want)
		}
	}
	if got := RetryDelay(12, false); got != RetryHardMax {
		t.Fatalf("hard cap: %v", got)
	}
}

func TestTransientFailureDetection(t *testing.T) {
	for _, message := range []string{
		"无法通过 HTTPS 连接 DNSPod（dial tcp: lookup dnspod.tencentcloudapi.com: no such host）",
		"connect timed out",
		"connection refused",
	} {
		if !IsTransientFailure(message) {
			t.Fatalf("%q must be transient", message)
		}
	}
	for _, message := range []string{
		"DNSPod AuthFailure.SignatureFailure",
		"urn:ietf:params:acme:error:dns",
	} {
		if IsTransientFailure(message) {
			t.Fatalf("%q must not be transient", message)
		}
	}
}
