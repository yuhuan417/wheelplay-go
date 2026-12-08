package topology

import (
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const testARPTable = `IP address       HW type     Flags       HW address            Mask     Device
192.168.50.20    0x1         0x2         AA:BB:CC:DD:EE:01     *        wlan0
192.168.50.21    0x1         0x0         00:00:00:00:00:00     *        wlan0
192.168.50.22    0x1         0x2         01:00:5e:00:00:fb     *        wlan0
192.168.60.21    0x1         0x2         aa:bb:cc:dd:ee:02     *        usb0
192.168.50.20    0x1         0x2         aa:bb:cc:dd:ee:99     *        eth0
`

func writeARPTable(t *testing.T, body string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "arp")
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestLookupARPMACFiltersInterfaceFlagsAndUnicast(t *testing.T) {
	arpPath := writeARPTable(t, testARPTable)

	mac, err := LookupARPMAC(arpPath, net.ParseIP("192.168.50.20"), "wlan0")
	if err != nil {
		t.Fatal(err)
	}
	if mac != "aa:bb:cc:dd:ee:01" {
		t.Fatalf("wlan0 mac = %q, want aa:bb:cc:dd:ee:01", mac)
	}

	// Interface filter selects the matching device when IPs collide.
	mac, err = LookupARPMAC(arpPath, net.ParseIP("192.168.50.20"), "eth0")
	if err != nil || mac != "aa:bb:cc:dd:ee:99" {
		t.Fatalf("eth0 mac = %q err=%v", mac, err)
	}

	// Incomplete ARP entry (flags 0x0 / zero MAC) is ignored.
	mac, err = LookupARPMAC(arpPath, net.ParseIP("192.168.50.21"), "wlan0")
	if err != nil || mac != "" {
		t.Fatalf("incomplete entry returned mac=%q err=%v", mac, err)
	}

	// Multicast MAC is rejected.
	mac, err = LookupARPMAC(arpPath, net.ParseIP("192.168.50.22"), "wlan0")
	if err != nil || mac != "" {
		t.Fatalf("multicast entry returned mac=%q err=%v", mac, err)
	}

	// Wrong interface returns empty without error.
	mac, err = LookupARPMAC(arpPath, net.ParseIP("192.168.60.21"), "wlan0")
	if err != nil || mac != "" {
		t.Fatalf("other-interface entry returned mac=%q err=%v", mac, err)
	}
}

func TestCarPlayDHCPStoreWritesOnceAndSkipsExistingToAvoidEMMCWear(t *testing.T) {
	dir := t.TempDir()
	confPath := filepath.Join(dir, "wheelplay-carplay-dhcp.conf")
	arpPath := writeARPTable(t, testARPTable)

	store := NewCarPlayDHCPStore(confPath, func() string { return "wlan0" })
	store.arpPath = arpPath

	// First connection learns and writes the drop-in.
	mac, written, err := store.RecordPeerIP(net.ParseIP("192.168.50.20"))
	if err != nil {
		t.Fatal(err)
	}
	if mac != "aa:bb:cc:dd:ee:01" || !written {
		t.Fatalf("first record = (%q, %v), want (aa:bb:cc:dd:ee:01, true)", mac, written)
	}

	data, err := os.ReadFile(confPath)
	if err != nil {
		t.Fatal(err)
	}
	want := strings.Join([]string{
		carplayDHCPHeader,
		carplayDHCPRouterOption,
		carplayDHCPDNSOption,
		"dhcp-host=aa:bb:cc:dd:ee:01,set:carplay-only",
		"",
	}, "\n")
	if string(data) != want {
		t.Fatalf("written conf:\n%s\nwant:\n%s", data, want)
	}

	// Pin mtime to an old timestamp so any unexpected rewrite is caught.
	oldTime := time.Date(2025, 1, 1, 0, 0, 0, 0, time.UTC)
	if err := os.Chtimes(confPath, oldTime, oldTime); err != nil {
		t.Fatal(err)
	}

	// Second call in the same boot hits the in-memory cache and does not write.
	mac, written, err = store.RecordPeerIP(net.ParseIP("192.168.50.20"))
	if err != nil || mac != "aa:bb:cc:dd:ee:01" || written {
		t.Fatalf("same-boot repeat = (%q, %v, %v), want no write", mac, written, err)
	}

	// Fresh process after reboot reads existing file first and skips rewriting.
	rebooted := NewCarPlayDHCPStore(confPath, func() string { return "wlan0" })
	rebooted.arpPath = arpPath
	mac, written, err = rebooted.RecordPeerIP(net.ParseIP("192.168.50.20"))
	if err != nil || mac != "aa:bb:cc:dd:ee:01" || written {
		t.Fatalf("post-reboot repeat = (%q, %v, %v), want no write", mac, written, err)
	}

	info, err := os.Stat(confPath)
	if err != nil {
		t.Fatal(err)
	}
	if !info.ModTime().Equal(oldTime) {
		t.Fatalf("file was rewritten unnecessarily: mtime=%v want=%v", info.ModTime(), oldTime)
	}
	if info.Mode().Perm() != 0o644 {
		t.Fatalf("file mode = %o, want 0644", info.Mode().Perm())
	}

	// A second iPhone MAC is appended while keeping the first.
	written, err = rebooted.RecordMAC("22:33:44:55:66:77")
	if err != nil || !written {
		t.Fatalf("second MAC = (%v, %v), want (true, nil)", written, err)
	}
	data, err = os.ReadFile(confPath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), "dhcp-host=aa:bb:cc:dd:ee:01,set:carplay-only\n") ||
		!strings.Contains(string(data), "dhcp-host=22:33:44:55:66:77,set:carplay-only\n") {
		t.Fatalf("both MACs must be preserved:\n%s", data)
	}
}

func TestCarPlayDHCPStoreCapsRememberedMACs(t *testing.T) {
	dir := t.TempDir()
	confPath := filepath.Join(dir, "wheelplay-carplay-dhcp.conf")
	store := NewCarPlayDHCPStore(confPath, nil)

	for i := 0; i < maxCarPlayDHCPMACs+5; i++ {
		mac := fmt.Sprintf("02:00:00:00:00:%02x", i)
		if _, err := store.RecordMAC(mac); err != nil {
			t.Fatal(err)
		}
	}
	data, err := os.ReadFile(confPath)
	if err != nil {
		t.Fatal(err)
	}
	_, _, macs := parseCarPlayDHCPConf(data)
	if len(macs) != maxCarPlayDHCPMACs {
		t.Fatalf("remembered MAC count = %d, want %d", len(macs), maxCarPlayDHCPMACs)
	}
	if macs[0] != fmt.Sprintf("02:00:00:00:00:%02x", 5) {
		t.Fatalf("oldest kept MAC = %q, want index 5", macs[0])
	}
}

func TestCarPlayDHCPStoreIgnoresLoopbackAndMissingParentDir(t *testing.T) {
	store := NewCarPlayDHCPStore(filepath.Join(t.TempDir(), "missing", "conf"), nil)
	if mac, written, err := store.RecordPeerIP(net.ParseIP("127.0.0.1")); err != nil || written || mac != "" {
		t.Fatalf("loopback = (%q, %v, %v), want ignored", mac, written, err)
	}
	if written, err := store.RecordMAC("02:11:22:33:44:55"); err == nil || written {
		t.Fatalf("missing parent dir must fail without writing: written=%v err=%v", written, err)
	}
}
