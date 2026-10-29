// Package rootnet implements the Tesla compatibility layer: root-shell
// routing transactions (iptables DNAT of ports 80/443 onto the web listeners),
// the ConnMan Wi-Fi probe responder and the DNS redirect for the probe
// domains. It is a Go port of WheelPlay's web/RootHttpRouting.kt,
// RootWebPorts.kt, TeslaHttpCompatibility.kt and TeslaWifiProbe.kt.
package rootnet

import (
	"fmt"
	"strings"
)

// Plan describes one routing transaction (RootHttpPlan).
type Plan struct {
	Address          string // shared /32 address, e.g. 100.96.0.1
	HTTPPort         int    // web HTTP listener port (1024..65535)
	HTTPSPort        int    // web HTTPS listener port, 0 = none
	HTTPMappingPort  int    // 1..1023, default 80
	HTTPSMappingPort int    // 1..1023, default 443
	Downstreams      []Downstream
	Probe            bool   // answer the ConnMan connectivity check
	DNSPort          int    // local probe DNS port, default 15353
	RouteTable       string // Linux routing table for the return path ("main")
}

// Downstream is one hotspot-facing interface.
type Downstream struct {
	Name   string // interface name, validated
	Index  int    // >= 1
	Subnet string // a.b.c.d/p, prefix 1..30
}

// Gateway returns the subnet base address (the hotspot gateway IP).
func (d Downstream) Gateway() string {
	ip, prefix, ok := parseSubnet(d.Subnet)
	if !ok {
		return ""
	}
	return networkAddress(ip, prefix)
}

// validation errors surface the original user-facing conditions.
func (p *Plan) validate() error {
	if !isValidSharedAddress(p.Address) {
		return fmt.Errorf("共享 IP 与热点网关相同，请选择其他地址")
	}
	if p.HTTPPort < 1024 || p.HTTPPort > 65535 {
		return fmt.Errorf("Web 监听端口必须为 1024–65535")
	}
	if p.HTTPSPort != 0 && (p.HTTPSPort < 1024 || p.HTTPSPort > 65535 || p.HTTPSPort == p.HTTPPort) {
		return fmt.Errorf("HTTPS 监听端口必须为 1024–65535 且与 HTTP 不同")
	}
	if p.HTTPMappingPort < 1 || p.HTTPMappingPort > 1023 {
		return fmt.Errorf("映射端口必须为 1–1023")
	}
	if p.HTTPSPort != 0 {
		if p.HTTPSMappingPort < 1 || p.HTTPSMappingPort > 1023 {
			return fmt.Errorf("映射端口必须为 1–1023")
		}
		if p.HTTPSMappingPort == p.HTTPMappingPort {
			return fmt.Errorf("HTTP 与 HTTPS 映射端口不能相同")
		}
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
		if _, _, ok := parseSubnet(d.Subnet); !ok {
			return fmt.Errorf("子网不可用: %q", d.Subnet)
		}
		if seen[d.Name] {
			return fmt.Errorf("重复的下游接口: %s", d.Name)
		}
		seen[d.Name] = true
	}
	if p.Probe && p.HTTPMappingPort != 80 {
		return fmt.Errorf("联网检测应答需要映射 HTTP 端口为 80")
	}
	if p.RouteTable == "" {
		p.RouteTable = "main"
	}
	if p.DNSPort == 0 {
		p.DNSPort = 15353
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
	ip := func(args string) string { return fmt.Sprintf("ip -4 %s", args) }

	// 1. Shared address on loopback.
	steps = append(steps,
		[2]string{ip(fmt.Sprintf("address add %s/32 dev lo", p.Address)),
			ip(fmt.Sprintf("address del %s/32 dev lo", p.Address))})
	// 2. Local lookup rule.
	steps = append(steps,
		[2]string{ip(fmt.Sprintf("rule add to %s/32 lookup local priority 9000", p.Address)),
			ip(fmt.Sprintf("rule del to %s/32 lookup local priority 9000", p.Address))})

	ipt := "iptables -w 2"
	for _, d := range p.Downstreams {
		// 3. Return-path rule per downstream.
		steps = append(steps,
			[2]string{ip(fmt.Sprintf("rule add from %s/32 to %s iif lo lookup %s priority 9000", p.Address, d.Subnet, p.RouteTable)),
				ip(fmt.Sprintf("rule del from %s/32 to %s iif lo lookup %s priority 9000", p.Address, d.Subnet, p.RouteTable))})
		// 4. INPUT/OUTPUT allow for each listener port.
		ports := []int{p.HTTPPort}
		if p.HTTPSPort != 0 {
			ports = append(ports, p.HTTPSPort)
		}
		for _, port := range ports {
			steps = append(steps,
				[2]string{fmt.Sprintf("%s -I INPUT -i %s -d %s/32 -p tcp --dport %d -j ACCEPT", ipt, d.Name, p.Address, port),
					fmt.Sprintf("%s -D INPUT -i %s -d %s/32 -p tcp --dport %d -j ACCEPT", ipt, d.Name, p.Address, port)})
			steps = append(steps,
				[2]string{fmt.Sprintf("%s -I OUTPUT -o %s -s %s/32 -d %s -p tcp --sport %d -m conntrack --ctstate ESTABLISHED -j ACCEPT", ipt, d.Name, p.Address, d.Subnet, port),
					fmt.Sprintf("%s -D OUTPUT -o %s -s %s/32 -d %s -p tcp --sport %d -m conntrack --ctstate ESTABLISHED -j ACCEPT", ipt, d.Name, p.Address, d.Subnet, port)})
		}
		// 5. Probe DNS redirect.
		if p.Probe {
			gateway := d.Gateway()
			steps = append(steps,
				[2]string{fmt.Sprintf("%s -t nat -I PREROUTING -i %s -p udp --dport 53 -m comment --comment wheelplay-probe-dns -j DNAT --to-destination %s:%d", ipt, d.Name, gateway, p.DNSPort),
					fmt.Sprintf("%s -t nat -D PREROUTING -i %s -p udp --dport 53 -m comment --comment wheelplay-probe-dns -j DNAT --to-destination %s:%d", ipt, d.Name, gateway, p.DNSPort)})
			steps = append(steps,
				[2]string{fmt.Sprintf("%s -I INPUT -i %s -d %s/32 -p udp --dport %d -j ACCEPT", ipt, d.Name, gateway, p.DNSPort),
					fmt.Sprintf("%s -D INPUT -i %s -d %s/32 -p udp --dport %d -j ACCEPT", ipt, d.Name, gateway, p.DNSPort)})
			steps = append(steps,
				[2]string{fmt.Sprintf("%s -I OUTPUT -o %s -s %s/32 -d %s -p udp --sport %d -m conntrack --ctstate ESTABLISHED -j ACCEPT", ipt, d.Name, gateway, d.Subnet, p.DNSPort),
					fmt.Sprintf("%s -D OUTPUT -o %s -s %s/32 -d %s -p udp --sport %d -m conntrack --ctstate ESTABLISHED -j ACCEPT", ipt, d.Name, gateway, d.Subnet, p.DNSPort)})
		}
	}
	// 6. Port mappings on PREROUTING and OUTPUT.
	mappings := []struct{ public, listener int }{{p.HTTPMappingPort, p.HTTPPort}}
	if p.HTTPSPort != 0 {
		mappings = append(mappings, struct{ public, listener int }{p.HTTPSMappingPort, p.HTTPSPort})
	}
	for _, m := range mappings {
		for _, chain := range []string{"PREROUTING", "OUTPUT"} {
			steps = append(steps,
				[2]string{fmt.Sprintf("%s -t nat -I %s -d %s/32 -p tcp --dport %d -m comment --comment wheelplay-port-%d -j DNAT --to-destination :%d", ipt, chain, p.Address, m.public, m.public, m.listener),
					fmt.Sprintf("%s -t nat -D %s -d %s/32 -p tcp --dport %d -m comment --comment wheelplay-port-%d -j DNAT --to-destination :%d", ipt, chain, p.Address, m.public, m.public, m.listener)})
		}
	}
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
	ports := []int{p.HTTPMappingPort}
	if p.HTTPSPort != 0 {
		ports = append(ports, p.HTTPSMappingPort)
	}
	for _, port := range ports {
		hexPort := fmt.Sprintf("%04X", port)
		fmt.Fprintf(&b, `awk 'NR>1 && $4 == "0A"' /proc/net/tcp | grep -qi ':%s ' && { echo 'Port %d is already in use'; exit 1; }
`, hexPort, port)
		fmt.Fprintf(&b, `%s -t nat -S 2>/dev/null | grep -q -- '--comment "wheelplay-port-%d"' && { echo 'Port %d already has a WheelPlay forwarding rule'; exit 1; }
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
	b.WriteString("  printf 'WHEELPLAY_ROOT_STEP %s\\n' \"$*\" >&2\n")
	b.WriteString("  \"$@\" || { printf 'WHEELPLAY_ROOT_FAILED %s\\n' \"$*\" >&2; return 1; }\n")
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
		fmt.Fprintf(&b, "root_run %s || exit 1\n", shQuoteCommand(step[0]))
		b.WriteString(fmt.Sprintf("applied=%d\n", i+1))
	}
	b.WriteString("echo WHEELPLAY_HTTP_ROUTING_READY\n")
	b.WriteString("while IFS= read -r command; do [ \"$command\" = stop ] && break; done\n")
	return b.String(), nil
}

// shQuoteCommand quotes a command string for embedding in `root_run <cmd>`.
func shQuoteCommand(cmd string) string {
	return "'" + strings.ReplaceAll(cmd, "'", `'\"'\"'`) + "'"
}

// isValidSharedAddress checks a routable unicast IPv4 (TeslaHttpConfig):
// canonical dotted-decimal, first octet 1..223, not loopback, not link-local.
func isValidSharedAddress(address string) bool {
	ip, prefix, ok := parseSubnet(address + "/32")
	if !ok || prefix != 32 {
		return false
	}
	_ = ip
	parts := strings.Split(address, ".")
	if len(parts) != 4 {
		return false
	}
	first := 0
	if _, err := fmt.Sscanf(parts[0], "%d", &first); err != nil {
		return false
	}
	if first < 1 || first > 223 {
		return false
	}
	if strings.HasPrefix(address, "127.") || strings.HasPrefix(address, "169.254.") {
		return false
	}
	return true
}

// IsSharedAddress reports whether the address is RFC 6598 shared space
// (100.64.0.0/10).
func IsSharedAddress(address string) bool {
	ip, ok := parseIP(address)
	if !ok {
		return false
	}
	return ip[0] == 100 && ip[1] >= 64 && ip[1] <= 127
}
