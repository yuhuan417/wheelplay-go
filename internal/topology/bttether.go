// Package topology owns the single-radio network topology: the Wi-Fi radio
// stays in pure AP mode (iPhone and Tesla are clients) and outbound internet
// for certificate renewal rides on Bluetooth PAN (NAP) tethered to the
// iPhone. BNEP and the iAP2 RFCOMM link share the same hci adapter.
package topology

import (
	"context"
	"fmt"
	"net"
	"os/exec"
	"strings"
	"sync"
	"time"

	"github.com/godbus/dbus/v5"
)

// bluezNetwork abstracts the BlueZ PAN connection (test seam).
type bluezNetwork interface {
	// ConnectNAP connects to the device's NAP service and returns the BNEP
	// interface name (e.g. "bnep0").
	ConnectNAP(mac string) (string, error)
	// DisconnectNAP tears the PAN connection down.
	DisconnectNAP(mac string) error
}

// BtTether brings up outbound internet over the iPhone's Bluetooth tether.
type BtTether struct {
	MAC            string
	Bluez          bluezNetwork
	ConnectTimeout time.Duration
	DHCPTimeout    time.Duration
	Logger         func(string)

	// Test seams: DHCPFunc replaces the DHCP execution, InternetCheck the
	// outbound probe.
	DHCPFunc          func(ctx context.Context, iface string) error
	InternetCheck     func() bool
	ExistingInterface func() string

	iface string
	mu    struct {
		sync.Mutex
		connected bool
		owned     bool
	}
}

// NewBtTether builds the tether manager with the real BlueZ D-Bus backend.
func NewBtTether(mac string, logger func(string)) *BtTether {
	if logger == nil {
		logger = func(string) {}
	}
	return &BtTether{
		MAC:            mac,
		Bluez:          &bluezDBus{logger: logger},
		ConnectTimeout: 20 * time.Second,
		DHCPTimeout:    30 * time.Second,
		Logger:         logger,
	}
}

func (t *BtTether) log(msg string) {
	if t.Logger != nil {
		t.Logger(msg)
	}
}

// Connect establishes the PAN link and DHCP, returning the interface name.
func (t *BtTether) Connect(ctx context.Context) (string, error) {
	t.mu.Lock()
	if t.mu.connected && t.iface != "" {
		iface := t.iface
		t.mu.Unlock()
		return iface, nil
	}
	t.mu.Unlock()

	existing := existingBNEPInterface
	if t.ExistingInterface != nil {
		existing = t.ExistingInterface
	}
	if iface := existing(); iface != "" {
		t.mu.Lock()
		t.iface = iface
		t.mu.connected = true
		t.mu.owned = false
		t.mu.Unlock()
		t.log("bt-tether: reusing " + iface)
		return iface, nil
	}
	if strings.TrimSpace(t.MAC) == "" {
		return "", fmt.Errorf("蓝牙 PAN 未连接且未配置 iPhone MAC")
	}

	iface, err := t.Bluez.ConnectNAP(t.MAC)
	if err != nil {
		return "", fmt.Errorf("蓝牙 PAN 连接失败: %w", err)
	}
	if err := t.dhcp(ctx, iface); err != nil {
		_ = t.Bluez.DisconnectNAP(t.MAC)
		return "", err
	}
	t.mu.Lock()
	t.iface = iface
	t.mu.connected = true
	t.mu.owned = true
	t.mu.Unlock()
	t.log("bt-tether: " + iface + " up")
	return iface, nil
}

// Disconnect tears the PAN link down (best effort).
func (t *BtTether) Disconnect() {
	t.mu.Lock()
	connected := t.mu.connected
	owned := t.mu.owned
	t.iface = ""
	t.mu.connected = false
	t.mu.owned = false
	t.mu.Unlock()
	if !connected || !owned {
		return
	}
	if err := t.Bluez.DisconnectNAP(t.MAC); err != nil {
		t.log("bt-tether disconnect: " + err.Error())
	}
}

func existingBNEPInterface() string {
	interfaces, err := net.Interfaces()
	if err != nil {
		return ""
	}
	for _, iface := range interfaces {
		if !strings.HasPrefix(iface.Name, "bnep") || iface.Flags&net.FlagUp == 0 {
			continue
		}
		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}
		for _, addr := range addrs {
			if ipNet, ok := addr.(*net.IPNet); ok && ipNet.IP.To4() != nil && !ipNet.IP.IsLoopback() {
				return iface.Name
			}
		}
	}
	return ""
}

// HasInternet probes outbound TCP connectivity.
func (t *BtTether) HasInternet() bool {
	if t.InternetCheck != nil {
		return t.InternetCheck()
	}
	for _, target := range []string{"223.5.5.5:443", "119.29.29.29:443", "1.1.1.1:443"} {
		conn, err := net.DialTimeout("tcp", target, 4*time.Second)
		if err == nil {
			_ = conn.Close()
			return true
		}
	}
	return false
}

// dhcp dispatches to the injected seam or the real runner.
func (t *BtTether) dhcp(ctx context.Context, iface string) error {
	if t.DHCPFunc != nil {
		return t.DHCPFunc(ctx, iface)
	}
	return t.runDHCP(ctx, iface)
}

// runDHCP obtains an address on the BNEP interface. After DHCP the interface
// carries the default route and resolver entries, so ACME/DNSPod traffic
// flows without touching the Wi-Fi AP.
func (t *BtTether) runDHCP(ctx context.Context, iface string) error {
	clients := [][]string{
		{"udhcpc", "-i", iface, "-n", "-q", "-t", "4", "-T", "3"},
		{"dhclient", "-1", "-v", iface},
	}
	var lastErr error
	for _, cmd := range clients {
		out, err := exec.CommandContext(ctx, cmd[0], cmd[1:]...).CombinedOutput()
		if err == nil {
			if err := t.awaitAddress(iface); err == nil {
				return nil
			}
		}
		lastErr = fmt.Errorf("%s: %v: %s", cmd[0], err, strings.TrimSpace(string(out)))
	}
	if err := t.awaitAddress(iface); err == nil {
		return nil // address may have arrived via another daemon
	}
	return fmt.Errorf("BNEP DHCP 失败: %w", lastErr)
}

func (t *BtTether) awaitAddress(iface string) error {
	deadline := time.Now().Add(t.DHCPTimeout)
	for time.Now().Before(deadline) {
		ifaceObj, err := net.InterfaceByName(iface)
		if err == nil {
			addrs, err := ifaceObj.Addrs()
			if err == nil {
				for _, a := range addrs {
					if ipn, ok := a.(*net.IPNet); ok && ipn.IP.To4() != nil && !ipn.IP.IsLoopback() {
						return nil
					}
				}
			}
		}
		time.Sleep(500 * time.Millisecond)
	}
	return fmt.Errorf("BNEP 接口 %s 未获得 IPv4 地址", iface)
}

// bluezDBus implements bluezNetwork over the system D-Bus (org.bluez).
type bluezDBus struct {
	logger func(string)
}

// ConnectNAP finds the device object for the MAC and connects the NAP profile.
func (b *bluezDBus) ConnectNAP(mac string) (string, error) {
	conn, err := dbus.SystemBus()
	if err != nil {
		return "", fmt.Errorf("system bus: %w", err)
	}
	defer conn.Close()
	devicePath, err := b.findDevice(conn, mac)
	if err != nil {
		return "", err
	}
	network := conn.Object("org.bluez", devicePath)
	// Network1.Connect("nap") creates the BNEP link directly.
	call := network.Call("org.bluez.Network1.Connect", 0, "nap")
	if call.Err != nil {
		// Fall back to Device1.Connect (connects all profiles incl. PAN).
		if err := conn.Object("org.bluez", devicePath).Call("org.bluez.Device1.Connect", 0).Err; err != nil {
			return "", fmt.Errorf("bluetooth connect: %w", err)
		}
		if err := network.Call("org.bluez.Network1.Connect", 0, "nap").Err; err != nil {
			return "", fmt.Errorf("NAP connect: %w", err)
		}
	}
	// Read the resulting interface name.
	var iface string
	err = network.StoreProperty("org.bluez.Network1.Interface", &iface)
	if err != nil || iface == "" {
		iface = detectBnepIface()
	}
	if iface == "" {
		return "", fmt.Errorf("NAP 已连接但未找到 BNEP 接口")
	}
	return iface, nil
}

// DisconnectNAP tears the PAN link down.
func (b *bluezDBus) DisconnectNAP(mac string) error {
	conn, err := dbus.SystemBus()
	if err != nil {
		return err
	}
	defer conn.Close()
	devicePath, err := b.findDevice(conn, mac)
	if err != nil {
		return err
	}
	return conn.Object("org.bluez", devicePath).Call("org.bluez.Network1.Disconnect", 0).Err
}

// findDevice walks BlueZ's object tree for a Device1 with the given address.
func (b *bluezDBus) findDevice(conn *dbus.Conn, mac string) (dbus.ObjectPath, error) {
	managed := conn.Object("org.bluez", "/")
	var objects map[dbus.ObjectPath]map[string]map[string]dbus.Variant
	if err := managed.Call("org.freedesktop.DBus.ObjectManager.GetManagedObjects", 0).Store(&objects); err != nil {
		return "", fmt.Errorf("bluez objects: %w", err)
	}
	want := strings.ToUpper(mac)
	for path, ifaces := range objects {
		dev, ok := ifaces["org.bluez.Device1"]
		if !ok {
			continue
		}
		if addr, ok := dev["Address"]; ok && strings.EqualFold(addr.Value().(string), want) {
			return path, nil
		}
	}
	return "", fmt.Errorf("未配对的蓝牙设备 %s（请先在 bluetoothctl 中配对）", mac)
}

func detectBnepIface() string {
	ifaces, err := net.Interfaces()
	if err != nil {
		return ""
	}
	for _, i := range ifaces {
		if strings.HasPrefix(i.Name, "bnep") {
			return i.Name
		}
	}
	return ""
}
