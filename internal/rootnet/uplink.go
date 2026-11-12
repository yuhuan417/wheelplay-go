package rootnet

import (
	"net"
	"os/exec"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// UplinkMonitor caches whether this host currently has a working uplink.
//
// The probe DNS responder asks it for every check-name query, so the value must
// be cheap to read: a background worker refreshes it and callers only load an
// atomic flag (TeslaHttpCompatibility.uplinkOnlineProvider). Unlike the Android
// implementation there is no ConnectivityManager to consult, so a default route
// plus a TCP reachability probe stands in for NET_CAPABILITY_VALIDATED.
type UplinkMonitor struct {
	// Check replaces the default probe (tests).
	Check func() bool
	// Interval is the refresh period; defaults to 15 s.
	Interval time.Duration

	online atomic.Bool
	logger func(string)

	mu       sync.Mutex
	last     bool
	firstRun bool
}

// NewUplinkMonitor builds the monitor.
func NewUplinkMonitor(logger func(string)) *UplinkMonitor {
	if logger == nil {
		logger = func(string) {}
	}
	return &UplinkMonitor{Interval: 15 * time.Second, logger: logger, firstRun: true}
}

// Online reports the last observed state without blocking.
func (m *UplinkMonitor) Online() bool { return m.online.Load() }

// Run refreshes immediately and then every Interval until stop closes.
func (m *UplinkMonitor) Run(stop <-chan struct{}) {
	interval := m.Interval
	if interval <= 0 {
		interval = 15 * time.Second
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	m.Refresh()
	for {
		select {
		case <-stop:
			return
		case <-ticker.C:
			m.Refresh()
		}
	}
}

// Refresh performs one probe and records a transition in the log.
func (m *UplinkMonitor) Refresh() bool {
	check := m.Check
	if check == nil {
		check = defaultUplinkCheck
	}
	online := check()
	m.online.Store(online)
	m.mu.Lock()
	changed := m.firstRun || online != m.last
	m.firstRun = false
	m.last = online
	m.mu.Unlock()
	if changed {
		if online {
			m.logger("uplink: available; probe names resolve upstream")
		} else {
			m.logger("uplink: unavailable; probe names answered locally")
		}
	}
	return online
}

// defaultUplinkCheck requires a default route and a reachable TCP endpoint.
// Both targets are queried because mainland networks often block one of them.
func defaultUplinkCheck() bool {
	if !hasDefaultRoute() {
		return false
	}
	for _, target := range []string{"223.5.5.5:443", "1.1.1.1:443"} {
		conn, err := net.DialTimeout("tcp", target, 2*time.Second)
		if err == nil {
			_ = conn.Close()
			return true
		}
	}
	return false
}

func hasDefaultRoute() bool {
	out, err := exec.Command("ip", "-4", "route", "show", "default").Output()
	if err != nil {
		return false
	}
	return strings.TrimSpace(string(out)) != ""
}
