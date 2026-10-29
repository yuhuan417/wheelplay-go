package rootnet

import (
	"strings"
	"testing"
)

func testPlan() *Plan {
	return &Plan{
		Address:          "100.96.0.1",
		HTTPPort:         8080,
		HTTPSPort:        8443,
		HTTPMappingPort:  80,
		HTTPSMappingPort: 443,
		Downstreams:      []Downstream{{Name: "ap0", Index: 3, Subnet: "192.168.50.0/24"}},
		Probe:            true,
		DNSPort:          15353,
		RouteTable:       "main",
	}
}

func TestPlanScriptStructure(t *testing.T) {
	plan := testPlan()
	script, err := plan.Script()
	if err != nil {
		t.Fatal(err)
	}
	for _, marker := range []string{
		"WHEELPLAY_ROOT_STEP ",
		"WHEELPLAY_ROOT_FAILED ",
		"WHEELPLAY_ROOT_APPLYING",
		"WHEELPLAY_HTTP_ROUTING_READY",
		"WHEELPLAY_HTTP_ROUTING_CLEAN",
		"trap 'code=$?; trap - EXIT",
		`[ "$(id -u)" = 0 ]`,
	} {
		if !strings.Contains(script, marker) {
			t.Fatalf("script missing marker %q", marker)
		}
	}
	// Address on loopback, priority 9000, table main.
	if !strings.Contains(script, "ip -4 address add 100.96.0.1/32 dev lo") {
		t.Fatal("loopback /32 missing")
	}
	if !strings.Contains(script, "rule add to 100.96.0.1/32 lookup local priority 9000") {
		t.Fatal("local rule missing")
	}
	if !strings.Contains(script, "lookup main priority 9000") {
		t.Fatal("return-path rule missing")
	}
	// Port mapping on both chains with the wheelplay comment.
	if !strings.Contains(script, `--comment wheelplay-port-80 -j DNAT --to-destination :8080`) {
		t.Fatal("http mapping missing")
	}
	if !strings.Contains(script, `--comment wheelplay-port-443 -j DNAT --to-destination :8443`) {
		t.Fatal("https mapping missing")
	}
	if !strings.Contains(script, "wheelplay-probe-dns -j DNAT --to-destination 192.168.50.0:15353") &&
		!strings.Contains(script, "wheelplay-probe-dns -j DNAT --to-destination 192.168.50.1:15353") {
		t.Fatalf("probe DNS DNAT missing:\n%s", script)
	}
	// Cleanup reverts in reverse order: last-installed reverts first, so the
	// loopback address (installed first) reverts last in the script text.
	addrDel := strings.Index(script, "address del 100.96.0.1/32 dev lo")
	ruleDel := strings.Index(script, "rule del to 100.96.0.1/32")
	if addrDel < 0 || ruleDel < 0 || addrDel < ruleDel {
		t.Fatalf("cleanup order wrong: addr=%d rule=%d", addrDel, ruleDel)
	}
}

func TestPlanValidation(t *testing.T) {
	plan := testPlan()
	if err := plan.validate(); err != nil {
		t.Fatal(err)
	}
	bad := testPlan()
	bad.Address = "127.0.0.1"
	if err := bad.validate(); err == nil {
		t.Fatal("loopback address must be rejected")
	}
	bad = testPlan()
	bad.HTTPMappingPort = 8080
	if err := bad.validate(); err == nil {
		t.Fatal("mapping port above 1023 must be rejected")
	}
	bad = testPlan()
	bad.Probe = true
	bad.HTTPMappingPort = 8081
	if err := bad.validate(); err == nil {
		t.Fatal("probe requires http mapping port 80")
	}
	bad = testPlan()
	bad.Downstreams = []Downstream{{Name: "lo", Index: 1, Subnet: "192.168.50.0/24"}}
	if err := bad.validate(); err == nil {
		t.Fatal("lo must be rejected")
	}
}

func TestPreflight(t *testing.T) {
	preflight, err := testPlan().PortMappingPreflight()
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(preflight, ":0050 ") || !strings.Contains(preflight, "Port 80 is already in use") {
		t.Fatalf("port 80 check missing:\n%s", preflight)
	}
	if !strings.Contains(preflight, ":01BB ") || !strings.Contains(preflight, "Port 443 is already in use") {
		t.Fatal("port 443 check missing")
	}
	if !strings.Contains(preflight, `--comment "wheelplay-port-80"`) {
		t.Fatal("existing rule check missing")
	}
}

func TestDownstreamGateway(t *testing.T) {
	d := Downstream{Name: "ap0", Index: 1, Subnet: "192.168.50.77/24"}
	if d.Gateway() != "192.168.50.0" {
		t.Fatalf("gateway: %s", d.Gateway())
	}
	d2 := Downstream{Name: "ap0", Index: 1, Subnet: "10.1.2.3/30"}
	if d2.Gateway() != "10.1.2.0" {
		t.Fatalf("gateway /30: %s", d2.Gateway())
	}
}

func TestSharedAddress(t *testing.T) {
	if !IsSharedAddress("100.96.0.1") || !IsSharedAddress("100.64.0.1") || !IsSharedAddress("100.127.255.254") {
		t.Fatal("rfc6598 range")
	}
	if IsSharedAddress("100.128.0.1") || IsSharedAddress("100.63.255.255") {
		t.Fatal("outside range")
	}
	if isValidSharedAddress("127.0.0.1") || isValidSharedAddress("169.254.1.1") || isValidSharedAddress("0.0.0.0") {
		t.Fatal("invalid shared addresses")
	}
	if !isValidSharedAddress("100.96.0.1") || !isValidSharedAddress("192.168.7.3") {
		t.Fatal("valid addresses rejected")
	}
}

func TestNoHTTPSMappingWithoutHTTPS(t *testing.T) {
	plan := testPlan()
	plan.HTTPSPort = 0
	script, err := plan.Script()
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(script, "wheelplay-port-443") {
		t.Fatal("https mapping must not install without an https listener")
	}
}

func TestProbeDisabledWithoutPort80(t *testing.T) {
	plan := testPlan()
	plan.Probe = false
	script, err := plan.Script()
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(script, "wheelplay-probe-dns") {
		t.Fatal("probe rules must be absent when disabled")
	}
}
