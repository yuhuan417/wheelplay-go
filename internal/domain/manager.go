package domain

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// ManagerState is the user-facing certificate status (OwnDomainManager).
type ManagerState struct {
	Phase     string `json:"phase"` // 未启用/检查中/申请中/已启用/证书已就绪/失败
	Message   string `json:"message,omitempty"`
	Domain    string `json:"domain,omitempty"`
	Address   string `json:"address,omitempty"`
	CertUntil string `json:"certificateUntil,omitempty"`
	LastError string `json:"lastError,omitempty"`
}

// OwnDomainConfig is the persisted configuration (OwnDomainConfig.kt).
type OwnDomainConfig struct {
	Enabled   bool   `json:"enabled"`
	Subdomain string `json:"subdomain"`
	Token     string `json:"token"`
	Email     string `json:"email"`
}

// Domain returns the FQDN.
func (c *OwnDomainConfig) Domain() string {
	return strings.TrimSpace(c.Subdomain) + ".duckdns.org"
}

// Validate applies the OwnDomainConfig rules.
func (c *OwnDomainConfig) Validate() error {
	if !c.Enabled {
		return nil
	}
	if !validSubdomain(c.Subdomain) {
		return fmt.Errorf("子域名必须由小写字母、数字或连字符组成")
	}
	if len(c.Token) < 16 || len(c.Token) > 128 || !validToken(c.Token) {
		return fmt.Errorf("DuckDNS token 格式不正确")
	}
	if c.Email != "" && !validEmail(c.Email) {
		return fmt.Errorf("邮箱格式不正确")
	}
	return nil
}

func validSubdomain(s string) bool {
	if len(s) == 0 || len(s) > 63 {
		return false
	}
	for i, r := range s {
		ok := r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '-'
		if !ok || (r == '-' && i == 0) {
			return false
		}
	}
	return true
}

func validToken(s string) bool {
	for _, r := range s {
		ok := r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-'
		if !ok {
			return false
		}
	}
	return true
}

func validEmail(s string) bool {
	at := strings.IndexByte(s, '@')
	return at > 0 && strings.IndexByte(s[at:], '.') > 1 && !strings.ContainsAny(s, " \t")
}

// Manager ties DuckDNS + ACME + certificate installation together
// (OwnDomainManager.kt): 6 h cadence, 30-day renewal threshold and the
// 2/4/8/16/30-minute failure backoff.
type Manager struct {
	dir    string
	config OwnDomainConfig

	mu                sync.Mutex
	state             ManagerState
	nextCheckAt       time.Time
	failures          int
	lastRecordAddress string
	lastRecordAt      time.Time
	running           bool
	forceCh           chan struct{}
	stopped           bool

	// InstallHook installs a freshly issued identity into the web listener.
	InstallHook func(chainPEM, keyPEM []byte) error
	// SharedAddress returns the address to publish (the Tesla compat IP).
	SharedAddress func() string
	// now allows tests to control the clock.
	now func() time.Time
}

// NewManager builds the manager.
func NewManager(dir string, config OwnDomainConfig) *Manager {
	return &Manager{
		dir:     dir,
		config:  config,
		forceCh: make(chan struct{}, 1),
		now:     time.Now,
		state:   ManagerState{Phase: "未启用"},
	}
}

// SetConfig updates the configuration.
func (m *Manager) SetConfig(cfg OwnDomainConfig) {
	m.mu.Lock()
	m.config = cfg
	m.mu.Unlock()
}

// Config returns the current configuration.
func (m *Manager) Config() OwnDomainConfig {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.config
}

// State returns the status snapshot.
func (m *Manager) State() ManagerState {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.state
}

// RequestCheck forces an immediate check.
func (m *Manager) RequestCheck() {
	select {
	case m.forceCh <- struct{}{}:
	default:
	}
}

// Stop terminates the loop.
func (m *Manager) Stop() {
	m.mu.Lock()
	m.stopped = true
	m.mu.Unlock()
}

// Run is the scheduler loop (scheduleWithFixedDelay + nextCheckAt gate).
func (m *Manager) Run() {
	ticker := time.NewTicker(10 * time.Minute)
	defer ticker.Stop()
	for {
		m.mu.Lock()
		stopped := m.stopped
		force := len(m.forceCh) > 0
		if force {
			<-m.forceCh
		}
		due := m.now().After(m.nextCheckAt)
		m.mu.Unlock()
		if stopped {
			return
		}
		if force || due {
			m.runOnce(force)
		}
		select {
		case <-ticker.C:
		case <-m.forceCh:
		}
		m.mu.Lock()
		if m.stopped {
			m.mu.Unlock()
			return
		}
		m.mu.Unlock()
	}
}

func (m *Manager) setState(phase, message string) {
	m.mu.Lock()
	m.state.Phase = phase
	m.state.Message = message
	if cfg := m.config; cfg.Enabled {
		m.state.Domain = cfg.Domain()
	}
	m.mu.Unlock()
}

// runOnce performs one check pass (OwnDomainManager.runOnce).
func (m *Manager) runOnce(force bool) {
	m.mu.Lock()
	if m.running {
		m.mu.Unlock()
		return
	}
	cfg := m.config
	m.running = true
	m.mu.Unlock()
	defer func() {
		m.mu.Lock()
		m.running = false
		m.mu.Unlock()
	}()

	if !cfg.Enabled {
		m.mu.Lock()
		m.state = ManagerState{Phase: "未启用"}
		m.nextCheckAt = time.Time{}
		m.mu.Unlock()
		return
	}
	if err := cfg.Validate(); err != nil {
		m.fail(err.Error())
		return
	}
	address := ""
	if m.SharedAddress != nil {
		address = m.SharedAddress()
	}
	m.setState("检查中", "")

	// 1. DuckDNS A record (skip when fresh and unchanged).
	if err := m.updateRecord(cfg, address, force); err != nil {
		m.fail(err.Error())
		return
	}

	// 2. Valid certificate installed?
	if chain, err := m.readChain(); err == nil {
		if until, ok := CertificateValid(chain, cfg.Domain(), m.now()); ok {
			m.mu.Lock()
			m.state.Phase = "证书已就绪"
			m.state.Address = address
			m.state.CertUntil = until.Format(time.RFC3339)
			m.state.LastError = ""
			m.nextCheckAt = m.now().Add(CheckInterval)
			m.mu.Unlock()
			return
		}
	}

	// 3. Issue via ACME DNS-01.
	m.setState("申请中", "")
	directory := ProductionDirectory
	chainPEM, keyPEM, err := IssueCertificate(directory, cfg.Email, cfg.Domain(), cfg.Token, 0)
	if err != nil {
		m.fail(err.Error())
		return
	}
	if err := m.storeIdentity(chainPEM, keyPEM); err != nil {
		m.fail(err.Error())
		return
	}
	if m.InstallHook != nil {
		if err := m.InstallHook(chainPEM, keyPEM); err != nil {
			m.fail("证书安装失败: " + err.Error())
			return
		}
	}
	m.mu.Lock()
	until, _ := CertificateValid(chainPEM, cfg.Domain(), m.now())
	m.state.Phase = "已启用"
	m.state.Address = address
	m.state.CertUntil = until.Format(time.RFC3339)
	m.state.LastError = ""
	m.nextCheckAt = m.now().Add(CheckInterval)
	m.mu.Unlock()
}

// CheckOnce runs one synchronous check pass and returns the failure, if any
// (driven by the topology scheduler over Bluetooth tether).
func (m *Manager) CheckOnce() error {
	m.runOnce(true)
	state := m.State()
	if state.Phase == "失败" {
		return errors.New(state.LastError)
	}
	return nil
}

// updateRecord refreshes the DuckDNS A record with the 6 h freshness rule.
func (m *Manager) updateRecord(cfg OwnDomainConfig, address string, force bool) error {
	m.mu.Lock()
	fresh := m.lastRecordAddress == address && m.now().Sub(m.lastRecordAt) < RecordRefresh
	m.mu.Unlock()
	if fresh && !force {
		return nil
	}
	if address == "" {
		return fmt.Errorf("没有可用的访问地址")
	}
	client := &http.Client{Timeout: 30 * time.Second}
	result := UpdateAddress(client, cfg.Subdomain, cfg.Token, address)
	if result.Err != nil {
		return result.Err
	}
	if !result.OK {
		return fmt.Errorf("DuckDNS 更新解析失败：%s", truncate(result.Body, 160))
	}
	m.mu.Lock()
	m.lastRecordAddress = address
	m.lastRecordAt = m.now()
	m.mu.Unlock()
	return nil
}

func (m *Manager) fail(message string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.failures++
	if m.failures > MaxFailures {
		m.failures = MaxFailures
	}
	delay := RetryMin << (m.failures - 1)
	if delay > RetryMax || m.failures <= 0 {
		delay = RetryMax
	}
	m.state.Phase = "失败"
	m.state.Message = "证书或解析失败；现有证书保持不变"
	m.state.LastError = truncate(message, 500)
	m.nextCheckAt = m.now().Add(delay)
}

func (m *Manager) readChain() ([]byte, error) {
	return os.ReadFile(filepath.Join(m.dir, "chain.pem"))
}

func (m *Manager) storeIdentity(chainPEM, keyPEM []byte) error {
	if err := os.MkdirAll(m.dir, 0o700); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(m.dir, "chain.pem"), chainPEM, 0o600); err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(m.dir, "key.pem"), keyPEM, 0o600)
}

// AwaitInternet waits up to the timeout for outbound connectivity
// (OwnDomainManager.awaitInternetNetworks, adapted to Linux).
func AwaitInternet(ctx context.Context, timeout time.Duration) bool {
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		select {
		case <-ctx.Done():
			return false
		default:
		}
		if hasInternet() {
			return true
		}
		time.Sleep(250 * time.Millisecond)
	}
	return hasInternet()
}

func hasInternet() bool {
	// Any routable non-loopback address plus a DNS resolution success counts.
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return false
	}
	routable := false
	for _, a := range addrs {
		if ipn, ok := a.(*net.IPNet); ok && !ipn.IP.IsLoopback() && ipn.IP.To4() != nil {
			routable = true
		}
	}
	if !routable {
		return false
	}
	conn, err := net.DialTimeout("tcp", "1.1.1.1:443", 2*time.Second)
	if err != nil {
		return false
	}
	_ = conn.Close()
	return true
}

// LoadTLSIdentity builds a tls.Certificate from stored PEM files.
func LoadTLSIdentity(chainPEM, keyPEM []byte) (tls.Certificate, error) {
	return tls.X509KeyPair(chainPEM, keyPEM)
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n]
}

// http import guard.
var _ = http.MethodGet
