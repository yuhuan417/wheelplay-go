// Package radio implements the radio power management: STA association
// detection (WifiUplink.kt), hotspot interface discovery and the two-phase
// power-save standby/wake sequencing (RootRadioPower.kt), adapted to Linux
// tooling (rfkill / ip / iw / hostapd / nmcli).
package radio

import (
	"os/exec"
	"strings"
	"sync"
	"time"
)

// Uplink reports Wi-Fi STA association state (WifiUplink.kt): association
// only — internet reachability is deliberately not required because the
// car's connectivity check is answered locally.
type Uplink struct {
	// Iface restricts the check to one interface (empty = any).
	Iface string

	mu      sync.Mutex
	checked *bool
	state   *bool
}

// NewUplink creates the association detector.
func NewUplink() *Uplink { return &Uplink{} }

// commandOutput runs a command and returns trimmed output ("" on failure).
func commandOutput(name string, args ...string) string {
	out, err := exec.Command(name, args...).Output()
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(out))
}

// IsAssociated checks association via iw, then wpa_cli, then nmcli.
func (u *Uplink) IsAssociated() bool {
	u.mu.Lock()
	override := u.state
	u.mu.Unlock()
	if override != nil {
		return *override
	}
	ifaces := []string{u.Iface}
	if u.Iface == "" {
		ifaces = wifiInterfaceNames()
	}
	for _, iface := range ifaces {
		link := commandOutput("iw", "dev", iface, "link")
		if strings.Contains(link, "Connected to") {
			return true
		}
	}
	// wpa_cli fallback.
	status := commandOutput("wpa_cli", "status")
	if strings.Contains(status, "wpa_state=COMPLETED") {
		return true
	}
	// nmcli fallback.
	conn := commandOutput("nmcli", "-t", "-f", "DEVICE,STATE", "device", "status")
	for _, line := range strings.Split(conn, "\n") {
		if strings.HasSuffix(line, ":connected") && isWiFiDevice(strings.TrimSuffix(line, ":connected")) {
			return true
		}
	}
	return false
}

func isWiFiDevice(device string) bool {
	typ := commandOutput("nmcli", "-t", "-f", "DEVICE,TYPE", "device", "status")
	for _, line := range strings.Split(typ, "\n") {
		parts := strings.SplitN(line, ":", 2)
		if len(parts) == 2 && parts[0] == device && parts[1] == "wifi" {
			return true
		}
	}
	return false
}

func wifiInterfaceNames() []string {
	out := commandOutput("sh", "-c", "ls /sys/class/net 2>/dev/null")
	var names []string
	for _, name := range strings.Fields(out) {
		if strings.HasPrefix(name, "wlan") || strings.HasPrefix(name, "wlp") {
			names = append(names, name)
		}
	}
	return names
}

// SetOverride pins the association state (tests).
func (u *Uplink) SetOverride(state *bool) {
	u.mu.Lock()
	u.state = state
	u.mu.Unlock()
}

// AwaitAssociation polls every 250 ms until associated or the timeout
// elapses (WifiUplink.awaitAssociation).
func (u *Uplink) AwaitAssociation(timeout time.Duration, cancel func() bool) bool {
	deadline := time.Now().Add(timeout)
	for {
		if u.IsAssociated() {
			return true
		}
		if cancel != nil && cancel() {
			return false
		}
		if time.Now().After(deadline) {
			return false
		}
		time.Sleep(250 * time.Millisecond)
	}
}
