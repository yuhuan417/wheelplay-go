// Package rootnet implements the Tesla compatibility layer: root-shell
// routing transactions (iptables DNAT of ports 80/443 onto the web listeners),
// the ConnMan Wi-Fi probe responder and DNS answers for the probe
// domains. It is a Go port of WheelPlay's web/RootHttpRouting.kt,
// RootWebPorts.kt, TeslaHttpCompatibility.kt and TeslaWifiProbe.kt.
package rootnet

import (
	"fmt"
	"strings"
)

// Tesla networking is always active. dnsmasq forwards the probe names to
// dnsProbePort; ordinary DNS remains with dnsmasq.
const (
	SharedAddress    = "6.6.6.6"
	AccessAddress    = SharedAddress
	HTTPMappingPort  = 80
	HTTPSMappingPort = 443
)

// Plan describes a routing transaction for the current listeners and hotspot.
type Plan struct {
	HTTPPort    int // web HTTP listener port (1024..65535)
	HTTPSPort   int // web HTTPS listener port, 0 = none
	Downstreams []Downstream
}

// Downstream is one hotspot-facing interface.
type Downstream struct {
	Name    string // interface name, validated
	Index   int    // >= 1
	Address string // interface IPv4 address used for local HTTPS alias
	Subnet  string // a.b.c.d/p, prefix 1..30
}

// validation errors surface the original user-facing conditions.
func (p *Plan) validate() error {
	if p.HTTPPort != 0 && (p.HTTPPort < 1024 || p.HTTPPort > 65535) {
		return fmt.Errorf("Web 监听端口必须为 1024–65535")
	}
	if p.HTTPSPort != 0 && (p.HTTPSPort < 1024 || p.HTTPSPort > 65535 || (p.HTTPPort != 0 && p.HTTPSPort == p.HTTPPort)) {
		return fmt.Errorf("HTTPS 监听端口必须为 1024–65535 且与 HTTP 不同")
	}
	if p.HTTPPort == 0 && p.HTTPSPort == 0 {
		return fmt.Errorf("至少需要一个 Web 监听端口")
	}
	if len(p.Downstreams) == 0 {
		return fmt.Errorf("请先开启系统热点；未检测到可共享的 IPv4 热点接口")
	}
	seen := map[string]bool{}
	for _, d := range p.Downstreams {
		if d.Name == "lo" || !validIfaceName(d.Name) {
			return fmt.Errorf("接口名不可用: %q", d.Name)
		}
		if d.Index < 1 {
			return fmt.Errorf("接口索引不可用: %s", d.Name)
		}
		if ip, _, ok := parseSubnet(d.Subnet); !ok || ip == nil {
			return fmt.Errorf("子网不可用: %q", d.Subnet)
		}
		if d.Address != "" {
			if _, ok := parseIP(d.Address); !ok {
				return fmt.Errorf("接口 IPv4 地址不可用: %q", d.Address)
			}
		}
		if seen[d.Name] {
			return fmt.Errorf("重复的下游接口: %s", d.Name)
		}
		seen[d.Name] = true
	}
	return nil
}

func validIfaceName(name string) bool {
	if len(name) == 0 || len(name) > 15 {
		return false
	}
	for _, r := range name {
		ok := r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' ||
			r == '_' || r == '.' || r == '-'
		if !ok {
			return false
		}
	}
	return true
}

// steps returns the (apply, revert) command pairs in installation order.
// Every iptables call uses -w 2 and insert/-I with a matching delete/-D in
// the revert, mirroring RootHttpPlan.commands().
func (p *Plan) steps() ([][2]string, error) {
	if err := p.validate(); err != nil {
		return nil, err
	}
	var steps [][2]string
	ipt := "iptables -w 2"
	for _, d := range p.Downstreams {
		// AP requests to the car-facing public alias are redirected to the AP
		// address. The alias is never assigned to the host or exposed on WAN.
		var mappings []struct{ public, listener int }
		if p.HTTPPort != 0 {
			mappings = append(mappings, struct{ public, listener int }{HTTPMappingPort, p.HTTPPort})
		}
		if p.HTTPSPort != 0 {
			mappings = append(mappings, struct{ public, listener int }{HTTPSMappingPort, p.HTTPSPort})
		}
		for _, m := range mappings {
			steps = append(steps,
				[2]string{fmt.Sprintf("%s -I INPUT -i %s -d %s/32 -p tcp --dport %d -j ACCEPT", ipt, d.Name, d.Address, m.listener),
					fmt.Sprintf("%s -D INPUT -i %s -d %s/32 -p tcp --dport %d -j ACCEPT", ipt, d.Name, d.Address, m.listener)})
			steps = append(steps,
				[2]string{fmt.Sprintf("%s -I OUTPUT -o %s -s %s/32 -d %s -p tcp --sport %d -m conntrack --ctstate ESTABLISHED -j ACCEPT", ipt, d.Name, d.Address, d.Subnet, m.listener),
					fmt.Sprintf("%s -D OUTPUT -o %s -s %s/32 -d %s -p tcp --sport %d -m conntrack --ctstate ESTABLISHED -j ACCEPT", ipt, d.Name, d.Address, d.Subnet, m.listener)})
			steps = append(steps,
				[2]string{fmt.Sprintf("%s -t nat -I PREROUTING -i %s -d %s/32 -p tcp --dport %d -m comment --comment wheelplay-tesla-port-%d -j DNAT --to-destination %s:%d", ipt, d.Name, SharedAddress, m.public, m.public, d.Address, m.listener),
					fmt.Sprintf("%s -t nat -D PREROUTING -i %s -d %s/32 -p tcp --dport %d -m comment --comment wheelplay-tesla-port-%d -j DNAT --to-destination %s:%d", ipt, d.Name, SharedAddress, m.public, m.public, d.Address, m.listener)})
		}
	}
	// dnsmasq forwards the probe names over loopback. Keep replies reachable
	// even when the host's INPUT or OUTPUT policy is DROP.
	steps = append(steps,
		[2]string{fmt.Sprintf("%s -I INPUT -i lo -p udp --dport %d -j ACCEPT", ipt, dnsProbePort),
			fmt.Sprintf("%s -D INPUT -i lo -p udp --dport %d -j ACCEPT", ipt, dnsProbePort)},
		[2]string{fmt.Sprintf("%s -I OUTPUT -o lo -p udp --sport %d -j ACCEPT", ipt, dnsProbePort),
			fmt.Sprintf("%s -D OUTPUT -o lo -p udp --sport %d -j ACCEPT", ipt, dnsProbePort)})

	return steps, nil
}

// PortMappingPreflight returns the shell snippet checking that the mapped
// ports are free before any rule is installed (RootPortPlan.preflight).
func (p *Plan) PortMappingPreflight() (string, error) {
	if err := p.validate(); err != nil {
		return "", err
	}
	var b strings.Builder
	b.WriteString("[ -r /proc/net/tcp ] || { echo 'Cannot check occupied ports'; exit 1; }\n")
	var ports []int
	if p.HTTPPort != 0 {
		ports = append(ports, HTTPMappingPort)
	}
	if p.HTTPSPort != 0 {
		ports = append(ports, HTTPSMappingPort)
	}
	for _, port := range ports {
		hexPort := fmt.Sprintf("%04X", port)
		fmt.Fprintf(&b, `awk 'NR>1 && $4 == "0A"' /proc/net/tcp | grep -qi ':%s ' && { echo 'Port %d is already in use'; exit 1; }
`, hexPort, port)
		fmt.Fprintf(&b, `%s -t nat -S 2>/dev/null | grep -q -- '--comment wheelplay-tesla-port-%d' && { echo 'Port %d already has a WheelPlay forwarding rule'; exit 1; }
`, "iptables -w 2", port, port)
	}
	return b.String(), nil
}

// Script renders the full transaction shell script (rootScript): the shell
// owns the transaction — closing stdin (process death) triggers the EXIT trap
// which reverts applied steps in reverse, then prints WHEELPLAY_HTTP_ROUTING_CLEAN.
func (p *Plan) Script() (string, error) {
	steps, err := p.steps()
	if err != nil {
		return "", err
	}
	preflight, err := p.PortMappingPreflight()
	if err != nil {
		return "", err
	}
	var b strings.Builder
	b.WriteString("root_run() {\n")
	b.WriteString("  \"$@\" || { printf 'WHEELPLAY_ROOT_FAILED %s\\n' \"$*\" >&2; return 1; }\n")
	b.WriteString("  printf 'WHEELPLAY_ROOT_STEP %s\\n' \"$*\" >&2\n")
	b.WriteString("}\n")
	b.WriteString("applied=0\n")
	b.WriteString("cleanup() {\n  failed=0\n")
	for i := len(steps) - 1; i >= 0; i-- {
		fmt.Fprintf(&b, "  if [ \"$applied\" -ge %d ]; then %s || failed=1; fi\n", i+1, steps[i][1])
	}
	b.WriteString("  [ \"$failed\" = 0 ] && echo WHEELPLAY_HTTP_ROUTING_CLEAN\n")
	b.WriteString("  return \"$failed\"\n")
	b.WriteString("}\n")
	b.WriteString("trap 'code=$?; trap - EXIT; cleanup || code=1; exit \"$code\"' EXIT\n")
	b.WriteString("trap 'exit 1' HUP INT TERM\n")
	b.WriteString("[ \"$(id -u)\" = 0 ] || { echo 'Root authorization required'; exit 1; }\n")
	b.WriteString(preflight)
	b.WriteString("echo WHEELPLAY_ROOT_APPLYING\n")
	for i, step := range steps {
		fmt.Fprintf(&b, "root_run %s || exit 1\n", step[0])
		b.WriteString(fmt.Sprintf("applied=%d\n", i+1))
	}
	b.WriteString("echo WHEELPLAY_HTTP_ROUTING_READY\n")
	b.WriteString("while IFS= read -r command; do [ \"$command\" = stop ] && break; done\n")
	return b.String(), nil
}
