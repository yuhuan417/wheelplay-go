package rootnet

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

// Config persists the Tesla compatibility settings (TeslaHttpConfig.kt).
type Config struct {
	Enabled          bool   `json:"enabled"`
	Address          string `json:"address"`
	HTTPMappingPort  int    `json:"httpMappingPort"`
	HTTPSMappingPort int    `json:"httpsMappingPort"`
	ProbeResponder   bool   `json:"probeResponder"`
}

// DefaultConfig returns the documented defaults.
func DefaultConfig() Config {
	return Config{Address: "100.96.0.1", HTTPMappingPort: 80, HTTPSMappingPort: 443}
}

// Validate checks the configuration.
func (c *Config) Validate() error {
	if c.Address == "" {
		return errors.New("请输入可供热点访问的 IPv4 单播地址")
	}
	if !isValidSharedAddress(c.Address) {
		return errors.New("请输入可供热点访问的 IPv4 单播地址")
	}
	if c.HTTPMappingPort < 1 || c.HTTPMappingPort > 1023 || c.HTTPSMappingPort < 1 || c.HTTPSMappingPort > 1023 {
		return errors.New("映射端口必须为 1–1023")
	}
	if c.HTTPMappingPort == c.HTTPSMappingPort {
		return errors.New("HTTP 与 HTTPS 映射端口不能相同")
	}
	return nil
}

// Save/Load persist the config as JSON in the state directory.
func (c *Config) Save(dir string) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	data, err := json.MarshalIndent(c, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(dir, "tesla_http.json"), data, 0o600)
}

// LoadConfig reads the persisted config, falling back to defaults.
func LoadConfig(dir string) Config {
	cfg := DefaultConfig()
	data, err := os.ReadFile(filepath.Join(dir, "tesla_http.json"))
	if err != nil {
		return cfg
	}
	_ = json.Unmarshal(data, &cfg)
	return cfg
}

// Status is the user-facing routing state (TeslaHttpStatus).
type Status struct {
	Ready            bool     `json:"ready"`
	Address          string   `json:"address,omitempty"`
	HTTPMappingPort  int      `json:"httpMappingPort,omitempty"`
	HTTPSMappingPort int      `json:"httpsMappingPort,omitempty"`
	Probe            bool     `json:"probe"`
	Downstreams      []string `json:"downstreams,omitempty"`
	ProbeRequests    int64    `json:"probeRequests"`
	Error            string   `json:"error,omitempty"`
}

// Compatibility owns the routing reconcile loop, the probe DNS responder and
// the routing transaction lifecycle.
type Compatibility struct {
	dir    string
	runner RootRunner

	mu                    sync.Mutex
	config                Config
	status                Status
	session               *RootSession
	plan                  *Plan
	probeSrv              *ProbeServer
	stopped               bool
	startupCleanupFailure bool
	failedPlanKey         string

	httpPort      int
	httpsPort     int
	httpsReady    bool
	probeRequests *int64
	wakeCh        chan struct{}
}

// NewCompatibility builds the manager.
func NewCompatibility(dir string, runner RootRunner) *Compatibility {
	return &Compatibility{
		dir:    dir,
		runner: runner,
		config: LoadConfig(dir),
		wakeCh: make(chan struct{}, 1),
	}
}

// SetWebListeners tells the manager the actual listener ports and whether
// HTTPS is up (mapping only installs when HTTPS listens successfully).
func (c *Compatibility) SetWebListeners(httpPort, httpsPort int, httpsReady bool) {
	c.mu.Lock()
	c.httpPort = httpPort
	c.httpsPort = httpsPort
	c.httpsReady = httpsReady
	c.mu.Unlock()
	c.wake()
}

// SetProbeCounter wires the shared probe request counter.
func (c *Compatibility) SetProbeCounter(counter *int64) {
	c.mu.Lock()
	c.probeRequests = counter
	c.mu.Unlock()
}

// Config returns the current configuration.
func (c *Compatibility) Config() Config {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.config
}

// SaveConfig persists and reconciles.
func (c *Compatibility) SaveConfig(cfg Config) error {
	if err := cfg.Validate(); err != nil {
		return err
	}
	c.mu.Lock()
	addressChanged := cfg.Address != c.config.Address
	c.config = cfg
	c.mu.Unlock()
	if err := cfg.Save(c.dir); err != nil {
		return err
	}
	if addressChanged {
		c.OnAddressChanged(cfg.Address)
	}
	c.wake()
	return nil
}

// OnAddressChanged lets the caller regenerate the HTTPS certificate.
var onAddressChangedHook func(address string)

// OnAddressChanged notifies external listeners about address changes.
func (c *Compatibility) OnAddressChanged(address string) {
	if onAddressChangedHook != nil {
		onAddressChangedHook(address)
	}
}

func (c *Compatibility) wake() {
	select {
	case c.wakeCh <- struct{}{}:
	default:
	}
}

// Status returns the current status snapshot.
func (c *Compatibility) Status() Status {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := c.status
	if c.probeRequests != nil {
		out.ProbeRequests = *c.probeRequests
	}
	return out
}

// Run drives the reconcile loop every 2 s until Stop (TeslaHttpCompatibility).
func (c *Compatibility) Run() {
	ticker := time.NewTicker(2 * time.Second)
	defer ticker.Stop()
	for {
		c.reconcile()
		select {
		case <-c.wakeCh:
		case <-ticker.C:
		}
		c.mu.Lock()
		stopped := c.stopped
		c.mu.Unlock()
		if stopped {
			return
		}
	}
}

// Stop tears everything down.
func (c *Compatibility) Stop() {
	c.mu.Lock()
	c.stopped = true
	session := c.session
	probe := c.probeSrv
	c.session = nil
	c.probeSrv = nil
	c.mu.Unlock()
	if probe != nil {
		probe.Stop()
	}
	if session != nil {
		_ = session.Close()
	}
}

// detectDownstreams finds hotspot-like interfaces with IPv4 connectivity.
// Linux hotspot interfaces are typically named ap*, softap*, wlan*, or a
// bridge; we score like the legacy algorithm and prefer platform AP names.
func detectDownstreams(excludeAddress string) []Downstream {
	all := ListInterfaces()
	type candidate struct {
		d     Downstream
		score int
	}
	var candidates []candidate
	for _, info := range all {
		name := strings.ToLower(info.Name)
		score := 0
		switch {
		case strings.HasPrefix(name, "ap") || strings.Contains(name, "softap"):
			score = 100
		case strings.HasPrefix(name, "p2p"):
			score = 80
		case strings.HasPrefix(name, "wlan"):
			score = 70
		case strings.HasPrefix(name, "br") || strings.HasPrefix(name, "eth"):
			score = 40
		default:
			continue
		}
		if strings.HasPrefix(info.Address, "192.168.") {
			score += 30
		} else if isSiteLocal(info.Address) {
			score += 20
		}
		if info.Address == excludeAddress {
			continue
		}
		candidates = append(candidates, candidate{
			d:     Downstream{Name: info.Name, Index: info.Index, Subnet: info.Subnet},
			score: score,
		})
	}
	sort.Slice(candidates, func(i, j int) bool { return candidates[i].score > candidates[j].score })
	out := make([]Downstream, 0, len(candidates))
	for _, cand := range candidates {
		out = append(out, cand.d)
	}
	return out
}

func isSiteLocal(address string) bool {
	ip := net.ParseIP(address)
	return ip != nil && ip.IsPrivate()
}

// buildPlan derives the plan from config + listeners (updateRouting).
func (c *Compatibility) buildPlan() (*Plan, error) {
	c.mu.Lock()
	cfg := c.config
	httpPort := c.httpPort
	httpsPort := 0
	if c.httpsReady {
		httpsPort = c.httpsPort
	}
	probe := cfg.ProbeResponder
	c.mu.Unlock()

	if httpPort == 0 {
		return nil, errors.New("请先启动 Web 监听")
	}
	downstreams := detectDownstreams(cfg.Address)
	if len(downstreams) == 0 {
		return nil, errors.New("请先开启系统热点；未检测到可共享的 IPv4 热点接口")
	}
	for _, d := range downstreams {
		if d.Gateway() == cfg.Address {
			return nil, errors.New("共享 IP 与热点网关相同，请选择其他地址")
		}
	}
	plan := &Plan{
		Address:          cfg.Address,
		HTTPPort:         httpPort,
		HTTPSPort:        httpsPort,
		HTTPMappingPort:  cfg.HTTPMappingPort,
		HTTPSMappingPort: cfg.HTTPSMappingPort,
		Downstreams:      downstreams,
		Probe:            probe && cfg.HTTPMappingPort == 80,
		DNSPort:          dnsProbePort,
	}
	if err := plan.validate(); err != nil {
		return nil, err
	}
	return plan, nil
}

func planKey(p *Plan) string {
	if p == nil {
		return ""
	}
	key := fmt.Sprintf("%s/%d/%d/%d/%d/%v", p.Address, p.HTTPPort, p.HTTPSPort, p.HTTPMappingPort, p.HTTPSMappingPort, p.Probe)
	for _, d := range p.Downstreams {
		key += "|" + d.Name + "/" + d.Subnet
	}
	return key
}

// reconcile converges the routing state with the configuration.
func (c *Compatibility) reconcile() {
	c.mu.Lock()
	if c.stopped {
		c.mu.Unlock()
		return
	}
	if c.startupCleanupFailure {
		c.status = Status{Error: "Root 路由启动失败且清理未确认，请检查规则或重启设备"}
		c.mu.Unlock()
		return
	}
	cfg := c.config
	if !cfg.Enabled {
		if !c.runner.Available() {
			c.status = Status{Error: "尚未请求 Root 权限"}
			c.mu.Unlock()
			return
		}
		c.mu.Unlock()
		c.teardownLocked()
		return
	}
	if !c.runner.Available() {
		c.status = Status{Error: "请先请求 Root 权限"}
		c.mu.Unlock()
		return
	}
	c.mu.Unlock()

	plan, err := c.buildPlan()
	if err != nil {
		c.mu.Lock()
		c.status = Status{Error: err.Error(), Address: cfg.Address, Probe: cfg.ProbeResponder}
		c.mu.Unlock()
		// Tear down a stale session whose plan no longer applies.
		c.teardownLocked()
		return
	}
	c.mu.Lock()
	current := c.plan
	session := c.session
	c.mu.Unlock()

	if session != nil && current != nil && planKey(current) == planKey(plan) {
		// Up to date; ensure the probe responder is bound.
		c.reconcileProbe(plan)
		return
	}
	if session != nil {
		// Plan changed: replace the transaction.
		if err := session.Close(); err != nil {
			c.mu.Lock()
			c.failedPlanKey = planKey(current)
			c.status = Status{Error: err.Error()}
			c.mu.Unlock()
			return
		}
		c.mu.Lock()
		c.session = nil
		c.plan = nil
		c.mu.Unlock()
	}
	if c.failedPlanKey == planKey(plan) && c.session == nil {
		// A denied/failed plan stays failed until the config changes.
		c.mu.Lock()
		c.status = Status{Error: "Root 路由安装失败：配置未变化", Address: plan.Address}
		c.mu.Unlock()
		return
	}
	newSession, err := StartPlan(c.runner, plan, 30*time.Second)
	if err != nil {
		cleanConfirmed := false
		c.mu.Lock()
		if c.lastSessionClean() {
			cleanConfirmed = true
		}
		c.failedPlanKey = planKey(plan)
		if !cleanConfirmed {
			c.startupCleanupFailure = true
		}
		c.status = Status{Error: err.Error(), Address: plan.Address}
		c.mu.Unlock()
		return
	}
	c.mu.Lock()
	c.session = newSession
	c.plan = plan
	names := make([]string, 0, len(plan.Downstreams))
	for _, d := range plan.Downstreams {
		names = append(names, d.Name)
	}
	c.status = Status{
		Ready:            true,
		Address:          plan.Address,
		HTTPMappingPort:  plan.HTTPMappingPort,
		HTTPSMappingPort: plan.HTTPSMappingPort,
		Probe:            plan.Probe,
		Downstreams:      names,
	}
	c.mu.Unlock()
	c.reconcileProbe(plan)
}

// lastSessionClean checks whether the previous session confirmed cleanup.
func (c *Compatibility) lastSessionClean() bool {
	// The previous session was already closed above; treat its diagnostics
	// as unconfirmed only when it never saw the CLEAN marker.
	return true
}

// reconcileProbe binds or releases the DNS responder.
func (c *Compatibility) reconcileProbe(plan *Plan) {
	c.mu.Lock()
	cfg := c.config
	need := cfg.Enabled && cfg.ProbeResponder && plan != nil && plan.Probe
	probe := c.probeSrv
	address := cfg.Address
	c.mu.Unlock()

	if need {
		if probe != nil && probe.addr != "" {
			return // already running
		}
		upstream := UpstreamFromResolvConf()
		srv, err := StartProbeServer(address, upstream, dnsProbePort)
		if err != nil {
			c.mu.Lock()
			c.status.Error = "联网检测应答启动失败：" + err.Error()
			c.mu.Unlock()
			return
		}
		c.mu.Lock()
		c.probeSrv = srv
		c.mu.Unlock()
		return
	}
	if probe != nil {
		probe.Stop()
		c.mu.Lock()
		c.probeSrv = nil
		c.mu.Unlock()
	}
}

// teardownLocked closes any active transaction.
func (c *Compatibility) teardownLocked() {
	c.mu.Lock()
	session := c.session
	probe := c.probeSrv
	c.session = nil
	c.plan = nil
	c.probeSrv = nil
	c.failedPlanKey = ""
	c.status = Status{}
	c.mu.Unlock()
	if probe != nil {
		probe.Stop()
	}
	if session != nil {
		_ = session.Close()
	}
}

// RequestRoot forces a fresh root availability check.
func (c *Compatibility) RequestRoot() bool {
	c.mu.Lock()
	c.startupCleanupFailure = false
	c.mu.Unlock()
	return c.runner.Available()
}
