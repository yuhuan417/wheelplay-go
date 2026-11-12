package topology

import (
	"fmt"
	"net"
	"os"
	"strconv"
	"strings"
)

// AppleVendorElement is the vendor element the public LIVI wireless CarPlay
// implementation advertises (ID 221, OUI 00:a0:40, type 0). Without it an
// iPhone can receive perfect credentials and still decline to join.
const AppleVendorElement = "dd0800a0400000020021"

// APIdentity is the hotspot identity read from the hostapd configuration —
// this is what 0x5703/0x4301 hands to the iPhone.
type APIdentity struct {
	SSID           string
	Passphrase     string
	Channel        int
	Interface      string
	VendorElements string
	SecurityType   byte
}

// HasAppleVendorElement reports whether the configuration publishes the
// element.
func (a APIdentity) HasAppleVendorElement() bool {
	return strings.Contains(a.VendorElements, AppleVendorElement)
}

// ReadHostapdIdentity parses the identity from a hostapd.conf.
func ReadHostapdIdentity(path string) (APIdentity, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return APIdentity{}, err
	}
	id := APIdentity{Channel: 0, SecurityType: 2}
	var keyMgmt string
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		key, value, found := strings.Cut(line, "=")
		if !found {
			continue
		}
		switch strings.TrimSpace(key) {
		case "ssid":
			id.SSID = strings.TrimSpace(value)
		case "wpa_passphrase":
			id.Passphrase = strings.TrimSpace(value)
		case "channel":
			if ch, err := strconv.Atoi(strings.TrimSpace(value)); err == nil {
				id.Channel = ch
			}
		case "interface":
			id.Interface = strings.TrimSpace(value)
		case "vendor_elements":
			id.VendorElements = strings.TrimSpace(value)
		case "wpa":
			if strings.TrimSpace(value) == "0" {
				id.SecurityType = 0
			}
		case "wpa_key_mgmt":
			keyMgmt = strings.ToUpper(strings.TrimSpace(value))
		}
	}
	if id.SSID == "" {
		return APIdentity{}, os.ErrInvalid
	}
	switch {
	case id.SecurityType == 0 || keyMgmt == "":
	case strings.Contains(keyMgmt, "SAE") && strings.Contains(keyMgmt, "WPA-PSK"):
		id.SecurityType = 3
	case strings.Contains(keyMgmt, "SAE"):
		id.SecurityType = 4
	}
	return id, nil
}

// InterfaceBSSID returns the AP interface's hardware address, or nil when the
// interface does not exist (it is only needed once the AP is up).
func InterfaceBSSID(name string) []byte {
	if name == "" {
		return nil
	}
	iface, err := net.InterfaceByName(name)
	if err != nil || len(iface.HardwareAddr) != 6 {
		return nil
	}
	return append([]byte{}, iface.HardwareAddr...)
}

// EnsureAppleVendorElement adds the element to the hostapd configuration so
// the next AP build publishes it; the running AP is never restarted for it.
// Returns true when the file changed.
func EnsureAppleVendorElement(path string) (bool, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return false, err
	}
	text := string(data)
	if strings.Contains(text, AppleVendorElement) {
		return false, nil
	}
	lines := strings.Split(text, "\n")
	found := false
	for i, line := range lines {
		key, value, ok := strings.Cut(strings.TrimSpace(line), "=")
		if !ok || strings.TrimSpace(key) != "vendor_elements" {
			continue
		}
		lines[i] = strings.TrimSpace(key) + "=" + strings.TrimRight(value, " ") + AppleVendorElement
		found = true
		break
	}
	if !found {
		if len(lines) > 0 && lines[len(lines)-1] != "" {
			lines = append(lines, "")
		}
		lines = append(lines, "vendor_elements="+AppleVendorElement, "")
	}
	info, err := os.Stat(path)
	if err != nil {
		return false, err
	}
	if err := os.WriteFile(path, []byte(strings.Join(lines, "\n")), info.Mode().Perm()); err != nil {
		return false, fmt.Errorf("hostapd 配置不可写: %w", err)
	}
	return true, nil
}
