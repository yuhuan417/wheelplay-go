package topology

import (
	"bytes"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
)

const (
	// DefaultCarPlayDHCPConf is the standalone dnsmasq drop-in managed by
	// wheelplay-go so learned CarPlay iPhones receive no AP gateway or DNS on
	// subsequent boots while other AP clients (such as Tesla) keep normal NAT.
	DefaultCarPlayDHCPConf = "/etc/dnsmasq.d/wheelplay-carplay-dhcp.conf"

	// DefaultARPTablePath is the Linux kernel IPv4 neighbor table.
	DefaultARPTablePath = "/proc/net/arp"

	carplayDHCPHeader       = "# Managed by wheelplay-go: keep CarPlay iPhones off AP gateway/DNS."
	carplayDHCPTag          = "carplay-only"
	carplayDHCPRouterOption = "dhcp-option=tag:carplay-only,option:router"
	carplayDHCPDNSOption    = "dhcp-option=tag:carplay-only,option:dns-server"
	maxCarPlayDHCPMACs      = 32
)

// CarPlayDHCPStore lazily records authenticated CarPlay iPhone MAC addresses
// into a dnsmasq drop-in file. It reads before writing and caches known MACs
// in memory so repeated connections cause zero eMMC writes.
type CarPlayDHCPStore struct {
	confPath  string
	arpPath   string
	ifaceFunc func() string

	mu    sync.Mutex
	known map[string]bool
}

// NewCarPlayDHCPStore creates a store writing to confPath. ifaceFunc, when
// non-nil and returning a non-empty interface name, restricts ARP lookups to
// that AP interface.
func NewCarPlayDHCPStore(confPath string, ifaceFunc func() string) *CarPlayDHCPStore {
	return &CarPlayDHCPStore{
		confPath:  confPath,
		arpPath:   DefaultARPTablePath,
		ifaceFunc: ifaceFunc,
		known:     make(map[string]bool),
	}
}

// RecordPeerIP resolves an IPv4 CarPlay peer through the kernel ARP table and
// persists its MAC if it is not already present in the dnsmasq drop-in.
func (s *CarPlayDHCPStore) RecordPeerIP(ip net.IP) (mac string, written bool, err error) {
	if s == nil || s.confPath == "" || ip == nil {
		return "", false, nil
	}
	ip4 := ip.To4()
	if ip4 == nil || ip4.IsLoopback() {
		return "", false, nil
	}
	iface := ""
	if s.ifaceFunc != nil {
		iface = strings.TrimSpace(s.ifaceFunc())
	}
	mac, err = LookupARPMAC(s.arpPath, ip4, iface)
	if err != nil || mac == "" {
		return "", false, err
	}
	written, err = s.RecordMAC(mac)
	return mac, written, err
}

// RecordMAC ensures mac is listed with set:carplay-only in confPath. It checks
// its in-memory cache first and reads the existing file before touching disk,
// returning written=false when no change is needed.
func (s *CarPlayDHCPStore) RecordMAC(mac string) (bool, error) {
	if s == nil || s.confPath == "" {
		return false, nil
	}
	norm, ok := normalizeUnicastMAC(mac)
	if !ok {
		return false, fmt.Errorf("invalid CarPlay client MAC: %q", mac)
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	if s.known[norm] {
		return false, nil
	}

	existing, readErr := os.ReadFile(s.confPath)
	if readErr != nil && !os.IsNotExist(readErr) {
		return false, readErr
	}

	hasRouter, hasDNS, macs := parseCarPlayDHCPConf(existing)
	present := make(map[string]bool, len(macs))
	for _, m := range macs {
		present[m] = true
	}
	if readErr == nil && hasRouter && hasDNS && present[norm] {
		s.replaceKnownLocked(macs)
		return false, nil
	}

	if !present[norm] {
		macs = append(macs, norm)
	}
	if len(macs) > maxCarPlayDHCPMACs {
		macs = macs[len(macs)-maxCarPlayDHCPMACs:]
	}

	rendered := renderCarPlayDHCPConf(macs)
	if readErr == nil && bytes.Equal(existing, rendered) {
		s.replaceKnownLocked(macs)
		return false, nil
	}

	dir := filepath.Dir(s.confPath)
	info, err := os.Stat(dir)
	if err != nil {
		return false, err
	}
	if !info.IsDir() {
		return false, fmt.Errorf("dnsmasq drop-in parent is not a directory: %s", dir)
	}

	if err := writeFileAtomic(dir, s.confPath, rendered, 0o644); err != nil {
		return false, err
	}
	s.replaceKnownLocked(macs)
	return true, nil
}

func (s *CarPlayDHCPStore) replaceKnownLocked(macs []string) {
	next := make(map[string]bool, len(macs))
	for _, m := range macs {
		next[m] = true
	}
	s.known = next
}

// LookupARPMAC returns the completed unicast MAC for ip from a Linux
// /proc/net/arp table, optionally restricted to iface.
func LookupARPMAC(arpPath string, ip net.IP, iface string) (string, error) {
	ip4 := ip.To4()
	if ip4 == nil {
		return "", nil
	}
	data, err := os.ReadFile(arpPath)
	if err != nil {
		return "", err
	}
	target := ip4.String()
	lines := strings.Split(string(data), "\n")
	for i, line := range lines {
		if i == 0 {
			continue // header
		}
		fields := strings.Fields(line)
		if len(fields) < 6 {
			continue
		}
		if fields[0] != target {
			continue
		}
		dev := fields[5]
		if iface != "" {
			if dev != iface {
				continue
			}
		} else if dev == "lo" {
			continue
		}
		flags, err := strconv.ParseUint(fields[2], 0, 32)
		if err != nil || flags&0x2 == 0 {
			continue // incomplete ARP entry
		}
		if mac, ok := normalizeUnicastMAC(fields[3]); ok {
			return mac, nil
		}
	}
	return "", nil
}

func parseCarPlayDHCPConf(data []byte) (hasRouter, hasDNS bool, macs []string) {
	seen := make(map[string]bool)
	for _, raw := range strings.Split(string(data), "\n") {
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		switch line {
		case carplayDHCPRouterOption, "dhcp-option=tag:" + carplayDHCPTag + ",3":
			hasRouter = true
			continue
		case carplayDHCPDNSOption, "dhcp-option=tag:" + carplayDHCPTag + ",6":
			hasDNS = true
			continue
		}
		if !strings.HasPrefix(line, "dhcp-host=") {
			continue
		}
		parts := strings.Split(strings.TrimPrefix(line, "dhcp-host="), ",")
		if len(parts) < 2 {
			continue
		}
		tagged := false
		for _, p := range parts[1:] {
			if strings.TrimSpace(p) == "set:"+carplayDHCPTag {
				tagged = true
				break
			}
		}
		if !tagged {
			continue
		}
		if mac, ok := normalizeUnicastMAC(parts[0]); ok && !seen[mac] {
			seen[mac] = true
			macs = append(macs, mac)
		}
	}
	return hasRouter, hasDNS, macs
}

func renderCarPlayDHCPConf(macs []string) []byte {
	var b strings.Builder
	b.WriteString(carplayDHCPHeader)
	b.WriteByte('\n')
	b.WriteString(carplayDHCPRouterOption)
	b.WriteByte('\n')
	b.WriteString(carplayDHCPDNSOption)
	b.WriteByte('\n')
	for _, mac := range macs {
		b.WriteString("dhcp-host=")
		b.WriteString(mac)
		b.WriteString(",set:")
		b.WriteString(carplayDHCPTag)
		b.WriteByte('\n')
	}
	return []byte(b.String())
}

func normalizeUnicastMAC(raw string) (string, bool) {
	hw, err := net.ParseMAC(strings.TrimSpace(raw))
	if err != nil || len(hw) != 6 {
		return "", false
	}
	allZero := true
	for _, b := range hw {
		if b != 0 {
			allZero = false
			break
		}
	}
	if allZero || hw[0]&1 != 0 {
		return "", false
	}
	return strings.ToLower(hw.String()), true
}

func writeFileAtomic(dir, target string, data []byte, mode os.FileMode) error {
	// Leading dot + .tmp suffix ensures dnsmasq's conf-dir glob never loads a
	// leftover temp file if power is cut mid-write.
	tmp, err := os.CreateTemp(dir, ".wheelplay-carplay-dhcp-*.tmp")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	cleanup := func() {
		_ = tmp.Close()
		_ = os.Remove(tmpPath)
	}
	if _, err := tmp.Write(data); err != nil {
		cleanup()
		return err
	}
	if err := tmp.Chmod(mode); err != nil {
		cleanup()
		return err
	}
	if err := tmp.Sync(); err != nil {
		cleanup()
		return err
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpPath)
		return err
	}
	if err := os.Rename(tmpPath, target); err != nil {
		_ = os.Remove(tmpPath)
		return err
	}
	return nil
}
