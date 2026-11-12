package rootnet

import (
	"errors"
	"fmt"
	"net"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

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
	runner RootRunner

	lifecycleMu           sync.Mutex
	mu                    sync.Mutex
	status                Status
	session               *RootSession
	plan                  *Plan
	probeSrv              *ProbeServer
	stopped               bool
	startupCleanupFailure bool

	httpPort         int
	httpsPort        int
	httpsReady       bool
	probeRequests    *int64
	uplinkOnline     func() bool
	upstreamOverride []string
	accessDomain     string
	wakeCh           chan struct{}
}

// NewCompatibility builds the manager.
func NewCompatibility(runner RootRunner) *Compatibility {
	return &Compatibility{
		runner: runner,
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

// SetUplinkOnline wires the cached uplink state used by the probe DNS
// responder: with a working uplink the car resolves the real services.
func (c *Compatibility) SetUplinkOnline(online func() bool) {
	c.mu.Lock()
	c.uplinkOnline = online
	c.mu.Unlock()
}

// SetProbeUpstream overrides the resolvers used for forwarded probe queries
// (--probe-upstream); empty means discover from the system.
func (c *Compatibility) SetProbeUpstream(servers []string) {
	c.mu.Lock()
	c.upstreamOverride = append([]string{}, servers...)
	c.mu.Unlock()
}

// SetAccessDomain configures the Tesla hostname answered locally with the
// AP-local public-address alias.
func (c *Compatibility) SetAccessDomain(host string) {
	c.mu.Lock()
	c.accessDomain = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(host)), ".")
	c.mu.Unlock()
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
		out.ProbeRequests = atomic.LoadInt64(c.probeRequests)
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
	c.lifecycleMu.Lock()
	defer c.lifecycleMu.Unlock()
	c.mu.Lock()
	c.stopped = true
	session := c.session
	probe := c.probeSrv
	c.session = nil
	c.probeSrv = nil
	c.plan = nil
	c.status = Status{}
	c.mu.Unlock()
	if probe != nil {
		probe.Stop()
	}
	if session != nil {
		_ = session.Close()
	}
	c.wake()
}

// downstreamScore ranks a candidate hotspot interface. uap0/wlp* are the
// usual Linux AP names (hostapd.conf interface=), in addition to Android's
// ap*/softap* and wlan*.
func downstreamScore(name, address string) (int, bool) {
	name = strings.ToLower(name)
	score := 0
	switch {
	case strings.HasPrefix(name, "ap") || strings.HasPrefix(name, "uap") || strings.Contains(name, "softap"):
		score = 100
	case strings.HasPrefix(name, "p2p"):
		score = 80
	case strings.HasPrefix(name, "wlan") || strings.HasPrefix(name, "wlp"):
		score = 70
	case strings.HasPrefix(name, "br") || strings.HasPrefix(name, "eth"):
		score = 40
	default:
		return 0, false
	}
	switch {
	case strings.HasPrefix(address, "192.168."):
		score += 30
	case isSiteLocal(address):
		score += 20
	}
	return score, true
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
		score, ok := downstreamScore(info.Name, info.Address)
		if !ok || info.Address == excludeAddress {
			continue
		}
		candidates = append(candidates, candidate{
			d:     Downstream{Name: info.Name, Index: info.Index, Address: info.Address, Subnet: info.Subnet},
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

// buildPlan derives the fixed Tesla routing plan from the live listeners.
func (c *Compatibility) buildPlan() (*Plan, error) {
	c.mu.Lock()
	httpPort := c.httpPort
	httpsPort := 0
	if c.httpsReady {
		httpsPort = c.httpsPort
	}
	c.mu.Unlock()

	if httpPort == 0 && httpsPort == 0 {
		return nil, errors.New("请先启动 Web 监听")
	}
	downstreams := detectDownstreams(SharedAddress)
	if len(downstreams) == 0 {
		return nil, errors.New("请先开启系统热点；未检测到可共享的 IPv4 热点接口")
	}
	plan := &Plan{
		HTTPPort:    httpPort,
		HTTPSPort:   httpsPort,
		Downstreams: downstreams,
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
	key := fmt.Sprintf("%d/%d", p.HTTPPort, p.HTTPSPort)
	for _, d := range p.Downstreams {
		key += "|" + d.Name + "/" + d.Subnet
	}
	return key
}

// reconcile keeps the Tesla routes aligned with the listeners and hotspot.
func (c *Compatibility) reconcile() {
	c.lifecycleMu.Lock()
	defer c.lifecycleMu.Unlock()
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
	if !c.runner.Available() {
		c.status = Status{Error: "Tesla 网络需要以 root 运行或配置免密 sudo"}
		c.mu.Unlock()
		return
	}
	c.mu.Unlock()

	plan, err := c.buildPlan()
	if err != nil {
		// Tear down a stale session whose plan no longer applies.
		c.teardownLocked()
		c.mu.Lock()
		if !c.startupCleanupFailure {
			c.status = Status{Error: err.Error(), Address: SharedAddress, Probe: true}
		}
		c.mu.Unlock()
		return
	}
	c.mu.Lock()
	current := c.plan
	session := c.session
	c.mu.Unlock()

	if session != nil && current != nil && planKey(current) == planKey(plan) && session.Running() {
		// Up to date; ensure the probe responder is bound.
		c.reconcileProbe()
		return
	}
	if session != nil {
		// Plan changed: replace the transaction.
		if err := session.Close(); err != nil {
			c.mu.Lock()
			c.startupCleanupFailure = true
			c.status = Status{Error: err.Error()}
			c.mu.Unlock()
			return
		}
		c.mu.Lock()
		c.session = nil
		c.plan = nil
		c.mu.Unlock()
	}
	newSession, err := StartPlan(c.runner, plan, 30*time.Second)
	if err != nil {
		c.mu.Lock()
		c.startupCleanupFailure = errors.Is(err, errCleanupUnconfirmed)
		c.status = Status{Error: err.Error(), Address: SharedAddress}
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
		Ready:            false,
		Address:          SharedAddress,
		HTTPMappingPort:  HTTPMappingPort,
		HTTPSMappingPort: 0,
		Probe:            true,
		Downstreams:      names,
	}
	if plan.HTTPSPort != 0 {
		c.status.HTTPSMappingPort = HTTPSMappingPort
	}
	c.mu.Unlock()
	c.reconcileProbe()
}

// reconcileProbe keeps the mandatory DNS responder available for dnsmasq.
// The lifecycle mutex serializes this with route installation and Stop.
func (c *Compatibility) reconcileProbe() {
	c.mu.Lock()
	probe := c.probeSrv
	uplink := c.uplinkOnline
	counter := c.probeRequests
	accessDomain := c.accessDomain
	override := append([]string{}, c.upstreamOverride...)
	c.mu.Unlock()

	if probe == nil {
		upstream := func() []string { return UpstreamResolvers(override) }
		srv, err := StartProbeServer(upstream, accessDomain, dnsProbePort, uplink, counter)
		if err != nil {
			c.mu.Lock()
			c.status.Ready = false
			c.status.Error = "联网检测应答启动失败：" + err.Error()
			c.mu.Unlock()
			return
		}
		c.mu.Lock()
		c.probeSrv = srv
		c.mu.Unlock()
	}
	c.mu.Lock()
	c.status.Ready = true
	c.status.Error = ""
	c.mu.Unlock()
}

// teardownLocked closes any active transaction.
func (c *Compatibility) teardownLocked() {
	c.mu.Lock()
	session := c.session
	probe := c.probeSrv
	c.session = nil
	c.plan = nil
	c.probeSrv = nil
	c.status = Status{}
	c.mu.Unlock()
	if probe != nil {
		probe.Stop()
	}
	if session != nil {
		if err := session.Close(); err != nil {
			c.mu.Lock()
			c.startupCleanupFailure = true
			c.status = Status{Error: err.Error()}
			c.mu.Unlock()
		}
	}
}
