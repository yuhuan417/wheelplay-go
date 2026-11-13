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

// Manager ties DNSPod + ACME + certificate installation together
// (OwnDomainManager.kt): 6 h cadence, 30-day renewal threshold and the
// transient/hard failure backoff ladders.
type Manager struct {
	dir    string
	config OwnDomainConfig

	mu                sync.Mutex
	state             ManagerState
	nextCheckAt       time.Time
	failures          int
	lastRecordAddress string
	lastRecordAt      time.Time
	lastAttemptedAddr string
	running           bool
	forceCh           chan struct{}
	stopped           bool
	stopCh            chan struct{}

	// InstallHook installs a freshly issued identity into the web listener.
	InstallHook func(chainPEM, keyPEM []byte) error
	// SharedAddress returns the address to publish (the Tesla compat IP).
	SharedAddress func() string
	// HTTPClient overrides the client used for DNSPod calls (tests).
	HTTPClient *http.Client
	// now allows tests to control the clock.
	now func() time.Time
}

// NewManager builds the manager.
func NewManager(dir string, config OwnDomainConfig) *Manager {
	config.Normalize()
	return &Manager{
		dir:     dir,
		config:  config,
		forceCh: make(chan struct{}, 1),
		stopCh:  make(chan struct{}),
		now:     time.Now,
		state:   ManagerState{Phase: "未启用"},
	}
}

// SetConfig updates the configuration.
func (m *Manager) SetConfig(cfg OwnDomainConfig) {
	cfg.Normalize()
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
	if !m.stopped {
		m.stopped = true
		close(m.stopCh)
	}
	m.mu.Unlock()
}

// Run is the scheduler loop (scheduleWithFixedDelay + nextCheckAt gate).
func (m *Manager) Run() {
	ticker := time.NewTicker(10 * time.Minute)
	defer ticker.Stop()
	force := false
	for {
		m.mu.Lock()
		stopped := m.stopped
		if len(m.forceCh) > 0 {
			<-m.forceCh
			force = true
		}
		due := m.now().After(m.nextCheckAt)
		m.mu.Unlock()
		if stopped {
			return
		}
		if force || due {
			m.runOnce(force)
			force = false
		}
		select {
		case <-m.stopCh:
			return
		case <-ticker.C:
			force = false
		case <-m.forceCh:
			force = true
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
	cfg.Normalize()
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
	// A new uplink restarts the backoff: the previous failures were about the
	// old network (OwnDomainManager.runOnce).
	m.mu.Lock()
	if address != m.lastAttemptedAddr {
		m.failures = 0
		m.lastAttemptedAddr = address
	}
	m.mu.Unlock()
	m.setState("检查中", "")

	// 1. DNSPod A record (skip when fresh and unchanged).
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

	// 3. Issue via ACME DNS-01 (DNSPod record API).
	m.setState("申请中", "")
	directory := ProductionDirectory
	chainPEM, keyPEM, err := IssueCertificate(cfg, directory, m.httpClient())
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
	m.runOnce(false)
	state := m.State()
	if state.Phase == "失败" {
		return errors.New(state.LastError)
	}
	return nil
}

// NextCheckInterval returns the fast retry cadence while the stored
// certificate is missing, invalid, mismatched, or within the renewal window.
func (m *Manager) NextCheckInterval() time.Duration {
	m.mu.Lock()
	cfg := m.config
	now := m.now
	m.mu.Unlock()
	if !cfg.Enabled {
		return CheckInterval
	}
	chain, err := m.readChain()
	if err != nil {
		return 5 * time.Minute
	}
	if _, valid := CertificateValid(chain, cfg.Domain(), now()); !valid {
		return 5 * time.Minute
	}
	return CheckInterval
}

// updateRecord refreshes the DNSPod A record with the 6 h freshness rule.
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
	if err := DnspodUpdateAddress(m.httpClient(), cfg, address); err != nil {
		return fmt.Errorf("DNSPod 更新解析失败：%w", err)
	}
	m.mu.Lock()
	m.lastRecordAddress = address
	m.lastRecordAt = m.now()
	m.mu.Unlock()
	return nil
}

// httpClient returns the DNSPod HTTP client, defaulting to a bounded timeout.
func (m *Manager) httpClient() *http.Client {
	if m.HTTPClient != nil {
		return m.HTTPClient
	}
	return &http.Client{Timeout: 30 * time.Second}
}

func (m *Manager) fail(message string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.failures++
	if m.failures > MaxFailures {
		m.failures = MaxFailures
	}
	delay := RetryDelay(m.failures, IsTransientFailure(message))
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
	// Mainland-reachable targets first: 1.1.1.1 is frequently blocked even
	// when the tether has working internet.
	for _, target := range []string{"223.5.5.5:443", "119.29.29.29:443", "1.1.1.1:443"} {
		conn, err := net.DialTimeout("tcp", target, 2*time.Second)
		if err == nil {
			_ = conn.Close()
			return true
		}
	}
	return false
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
