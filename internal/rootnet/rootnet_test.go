package rootnet

import (
	"strings"
	"testing"
)

func testPlan() *Plan {
	return &Plan{
		HTTPPort:    8080,
		HTTPSPort:   8443,
		Downstreams: []Downstream{{Name: "ap0", Index: 3, Address: "192.168.50.1", Subnet: "192.168.50.0/24"}},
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
	// AP-scoped forwarding of the same car-facing address used by probe DNS.
	if !strings.Contains(script, `-i ap0 -d 6.6.6.6/32 -p tcp --dport 80 -m comment --comment wheelplay-tesla-port-80 -j DNAT --to-destination 192.168.50.1:8080`) {
		t.Fatal("http mapping missing")
	}
	if !strings.Contains(script, `-i ap0 -d 6.6.6.6/32 -p tcp --dport 443 -m comment --comment wheelplay-tesla-port-443 -j DNAT --to-destination 192.168.50.1:8443`) {
		t.Fatal("https mapping missing")
	}
	if strings.Contains(script, "address add ") || strings.Contains(script, "lookup local priority") {
		t.Fatal("6.6.6.6 must remain an AP-scoped destination alias")
	}
}

func TestPlanValidation(t *testing.T) {
	plan := testPlan()
	if err := plan.validate(); err != nil {
		t.Fatal(err)
	}
	bad := testPlan()
	bad.Downstreams = []Downstream{{Name: "lo", Index: 1, Address: "192.168.50.1", Subnet: "192.168.50.0/24"}}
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
	if !strings.Contains(preflight, `--comment wheelplay-tesla-port-80`) {
		t.Fatal("existing rule check missing")
	}
}

func TestNoHTTPSMappingWithoutHTTPS(t *testing.T) {
	plan := testPlan()
	plan.HTTPSPort = 0
	script, err := plan.Script()
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(script, "wheelplay-tesla-port-443") {
		t.Fatal("https mapping must not install without an https listener")
	}
}

func TestHTTPSOnlyPlan(t *testing.T) {
	plan := testPlan()
	plan.HTTPPort = 0
	script, err := plan.Script()
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(script, "wheelplay-tesla-port-80") || strings.Contains(script, "--dport 80") {
		t.Fatal("HTTP mapping must not install without an HTTP listener")
	}
	if !strings.Contains(script, "wheelplay-tesla-port-443") {
		t.Fatal("HTTPS mapping must remain enabled")
	}
	if strings.Contains(script, ":0050 ") || strings.Contains(script, "Port 80 is already in use") {
		t.Fatal("HTTP preflight must be omitted")
	}
}

func TestDownstreamScoreRecognisesLinuxAPNames(t *testing.T) {
	cases := []struct {
		name, address string
		ok            bool
		minScore      int
	}{
		{"uap0", "192.168.50.1", true, 130},
		{"ap0", "192.168.50.1", true, 130},
		{"wlp2s0", "172.16.0.5", true, 90},
		{"wlan1", "10.0.0.2", true, 90},
		{"eth0", "192.168.1.2", true, 70},
		{"docker0", "172.17.0.1", false, 0},
		{"lo", "127.0.0.1", false, 0},
	}
	for _, tc := range cases {
		score, ok := downstreamScore(tc.name, tc.address)
		if ok != tc.ok {
			t.Fatalf("%s: ok=%v, want %v", tc.name, ok, tc.ok)
		}
		if ok && score < tc.minScore {
			t.Fatalf("%s: score %d < %d", tc.name, score, tc.minScore)
		}
	}
}

func TestProbeDNSUsesDnsmasq(t *testing.T) {
	plan := testPlan()
	script, err := plan.Script()
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(script, "wheelplay-probe-dns") {
		t.Fatal("dnsmasq-forwarding mode must not redirect all UDP/53")
	}
	if !strings.Contains(script, "-I INPUT -i lo -p udp --dport 15353 -j ACCEPT") {
		t.Fatal("probe DNS must be reachable from dnsmasq")
	}
	if !strings.Contains(script, "wheelplay-tesla-port-80") {
		t.Fatal("the HTTP check still needs the port-80 mapping")
	}
}

func TestNormalizeUpstreamsDropsLoopback(t *testing.T) {
	got := NormalizeUpstreams([]string{"127.0.0.1:53", "223.5.5.5", "223.5.5.5:53", "[::1]:53", "8.8.8.8:53"})
	want := []string{"223.5.5.5:53", "8.8.8.8:53"}
	if len(got) != len(want) {
		t.Fatalf("upstreams: %v", got)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("upstreams: %v, want %v", got, want)
		}
	}
}
