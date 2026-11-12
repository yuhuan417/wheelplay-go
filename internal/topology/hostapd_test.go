package topology

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const testHostapdConf = `interface=uap0
ssid=WheelPlay-AP
channel=6
wpa=2
wpa_passphrase=carplay-secret
wpa_key_mgmt=WPA-PSK
`

func writeConf(t *testing.T, body string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "hostapd.conf")
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestReadHostapdIdentityFields(t *testing.T) {
	id, err := ReadHostapdIdentity(writeConf(t, testHostapdConf))
	if err != nil {
		t.Fatal(err)
	}
	if id.SSID != "WheelPlay-AP" || id.Passphrase != "carplay-secret" {
		t.Fatalf("identity: %+v", id)
	}
	if id.Channel != 6 || id.Interface != "uap0" {
		t.Fatalf("channel/interface: %+v", id)
	}
	if id.SecurityType != 2 {
		t.Fatalf("WPA2 security type: %d", id.SecurityType)
	}
	if id.HasAppleVendorElement() {
		t.Fatal("element must not be reported before it is written")
	}
}

func TestHostapdSecurityMapping(t *testing.T) {
	cases := map[string]byte{
		"wpa=0\n":                           0,
		"wpa=2\nwpa_key_mgmt=WPA-PSK\n":     2,
		"wpa=2\nwpa_key_mgmt=SAE\n":         4,
		"wpa=2\nwpa_key_mgmt=SAE WPA-PSK\n": 3,
	}
	for extra, want := range cases {
		body := "interface=uap0\nssid=AP\n" + extra
		id, err := ReadHostapdIdentity(writeConf(t, body))
		if err != nil {
			t.Fatal(err)
		}
		if id.SecurityType != want {
			t.Fatalf("%q: security %d, want %d", extra, id.SecurityType, want)
		}
	}
}

func TestEnsureAppleVendorElement(t *testing.T) {
	path := writeConf(t, testHostapdConf)
	changed, err := EnsureAppleVendorElement(path)
	if err != nil {
		t.Fatal(err)
	}
	if !changed {
		t.Fatal("the element must be added")
	}
	data, _ := os.ReadFile(path)
	if !strings.Contains(string(data), "vendor_elements="+AppleVendorElement) {
		t.Fatalf("element missing:\n%s", data)
	}
	id, err := ReadHostapdIdentity(path)
	if err != nil {
		t.Fatal(err)
	}
	if !id.HasAppleVendorElement() {
		t.Fatal("identity must report the element")
	}
	// Idempotent.
	changed, err = EnsureAppleVendorElement(path)
	if err != nil || changed {
		t.Fatalf("second call changed=%v err=%v", changed, err)
	}
}

func TestEnsureAppleVendorElementAppendsToExistingList(t *testing.T) {
	path := writeConf(t, testHostapdConf+"vendor_elements=dd0a0050f204104a000110\n")
	if _, err := EnsureAppleVendorElement(path); err != nil {
		t.Fatal(err)
	}
	data, _ := os.ReadFile(path)
	line := ""
	for _, candidate := range strings.Split(string(data), "\n") {
		if strings.HasPrefix(candidate, "vendor_elements=") {
			line = candidate
		}
	}
	want := "vendor_elements=dd0a0050f204104a000110" + AppleVendorElement
	if line != want {
		t.Fatalf("line: %q, want %q", line, want)
	}
}

func TestInterfaceBSSIDHandlesMissingInterface(t *testing.T) {
	if got := InterfaceBSSID(""); got != nil {
		t.Fatalf("empty name: %v", got)
	}
	if got := InterfaceBSSID("definitely-not-an-interface"); got != nil {
		t.Fatalf("missing interface: %v", got)
	}
}
