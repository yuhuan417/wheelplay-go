package rootnet

import (
	"fmt"
	"log"
	"net"
	"os/exec"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/miekg/dns"

	"wheelplay-go/internal/probe"
)

// Probe DNS responder (TeslaWifiProbe.kt): bind an unprivileged UDP :15353,
// answer the Tesla connectivity-check domains with the shared address, and
// forward everything else to real upstream resolvers. When the box has a
// validated uplink the probe names are resolved upstream instead, so the car
// reaches the real services; the local alias remains the fallback that keeps
// the car online without one.

const dnsProbePort = 15353

// ProbeHosts are every domain the car's connectivity checks use.
var ProbeHosts = probe.Hosts()

// IsProbeHost reports whether the (lowercased, dot-trimmed) name is a probe.
func IsProbeHost(name string) bool { return probe.IsProbeHost(name) }

// probeUplinkCache caches the uplink decision so it is not re-evaluated per
// packet (ProbeUpstreamPreferenceTest).
const probeUplinkCache = 5 * time.Second

// ProbeDns answers probe queries and forwards the rest.
type ProbeDns struct {
	Upstream     []string        // upstream resolver host:port list
	UpstreamFn   func() []string // refreshed upstream list (takes precedence)
	UplinkOnline func() bool
	AccessDomain string // Tesla hostname resolved locally to AccessAddress
	Counter      *int64 // shared HTTP+DNS probe request counter

	mu           sync.Mutex
	cachedAt     time.Time
	cachedOnline bool

	upstreamMu   sync.Mutex
	upstreamAt   time.Time
	upstreamList []string
}

// Handle implements the dns.Handler interface semantics on one query.
func (p *ProbeDns) Handle(w dns.ResponseWriter, r *dns.Msg) {
	response := p.Answer(r)
	if response != nil {
		_ = w.WriteMsg(response)
	}
}

// Answer processes one DNS message.
func (p *ProbeDns) Answer(r *dns.Msg) *dns.Msg {
	if len(r.Question) != 1 {
		return p.servfail(r)
	}
	q := r.Question[0]
	name := strings.TrimSuffix(strings.ToLower(q.Name), ".")
	if p.AccessDomain != "" && name == p.AccessDomain {
		return p.localAnswer(r, AccessAddress)
	}
	if !IsProbeHost(name) {
		if reply, ok := p.forward(r); ok {
			return reply
		}
		return p.servfail(r)
	}
	if p.Counter != nil {
		atomic.AddInt64(p.Counter, 1)
	}
	// When Bluetooth PAN is online the car can reach the real probe host over
	// the AP gateway's uplink/NAT. Offline, resolve it to the AP-local alias.
	online := p.uplinkOnline()
	log.Printf("Wi-Fi 联网检测：DNS 查询 %s（上行=%v）", name, online)
	if online {
		if reply, ok := p.forward(r); ok {
			return reply
		}
	}
	return p.localAnswer(r, SharedAddress)
}

// localAnswer resolves a probe name to the shared address. AAAA and every
// other type get NOERROR with zero answers so the client falls back to A.
func (p *ProbeDns) localAnswer(r *dns.Msg, address string) *dns.Msg {
	q := r.Question[0]
	m := new(dns.Msg)
	m.SetReply(r)
	m.RecursionAvailable = true
	if q.Qtype == dns.TypeA {
		ip := net.ParseIP(address)
		if v4 := ip.To4(); v4 != nil {
			m.Answer = append(m.Answer, &dns.A{
				Hdr: dns.RR_Header{Name: q.Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60},
				A:   v4,
			})
		}
	}
	return m
}

// uplinkOnline reports the cached uplink state.
func (p *ProbeDns) uplinkOnline() bool {
	if p.UplinkOnline == nil {
		return false
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if time.Since(p.cachedAt) < probeUplinkCache {
		return p.cachedOnline
	}
	p.cachedOnline = p.UplinkOnline()
	p.cachedAt = time.Now()
	return p.cachedOnline
}

// forward relays the query to the upstream resolvers with a shared 2 s
// budget and a 300 ms floor per server (TeslaWifiProbe.forward).
func (p *ProbeDns) forward(r *dns.Msg) (*dns.Msg, bool) {
	servers := p.upstreams()
	if len(servers) == 0 {
		return nil, false
	}
	remaining := 2 * time.Second
	for i, server := range servers {
		serversLeft := len(servers) - i
		timeout := remaining / time.Duration(serversLeft)
		if timeout < 300*time.Millisecond {
			timeout = 300 * time.Millisecond
		}
		client := &dns.Client{Net: "udp", Timeout: timeout}
		reply, _, err := client.Exchange(r, server)
		remaining -= timeout
		if err == nil && reply != nil && reply.Rcode == dns.RcodeSuccess {
			// Accept only replies matching the transaction id.
			if reply.Id == r.Id {
				return reply, true
			}
		}
	}
	return nil, false
}

// upstreams returns the resolver list, refreshing a provider every 15 s
// (TeslaWifiProbe.upstreamProvider): the tether's DNS changes with the link.
func (p *ProbeDns) upstreams() []string {
	if p.UpstreamFn == nil {
		return p.Upstream
	}
	p.upstreamMu.Lock()
	defer p.upstreamMu.Unlock()
	if time.Since(p.upstreamAt) < 15*time.Second {
		return p.upstreamList
	}
	p.upstreamList = p.UpstreamFn()
	p.upstreamAt = time.Now()
	return p.upstreamList
}

func (p *ProbeDns) servfail(r *dns.Msg) *dns.Msg {
	m := new(dns.Msg)
	m.SetRcode(r, dns.RcodeServerFailure)
	return m
}

// ProbeServer owns the bound UDP socket.
type ProbeServer struct {
	server *dns.Server
	addr   string
}

// StartProbeServer binds the DNS responder on loopback for dnsmasq forwarding.
func StartProbeServer(upstream func() []string, accessDomain string, port int, uplink func() bool, counter *int64) (*ProbeServer, error) {
	probeDNS := &ProbeDns{UpstreamFn: upstream, AccessDomain: accessDomain, UplinkOnline: uplink, Counter: counter}
	pc, err := net.ListenPacket("udp4", fmt.Sprintf("127.0.0.1:%d", port))
	if err != nil {
		return nil, fmt.Errorf("probe dns: %w", err)
	}
	ready := make(chan struct{})
	server := &dns.Server{
		PacketConn:        pc,
		Handler:           dns.HandlerFunc(probeDNS.Handle),
		NotifyStartedFunc: func() { close(ready) },
	}
	go func() { _ = server.ActivateAndServe() }()
	<-ready
	return &ProbeServer{server: server, addr: pc.LocalAddr().String()}, nil
}

// Stop shuts the responder down.
func (s *ProbeServer) Stop() { _ = s.server.Shutdown() }

// UpstreamResolvers returns the servers used for forwarded queries.
//
// An explicit override (--probe-upstream) wins. Otherwise the system resolver
// files and the default gateway are consulted. Loopback entries are dropped:
// when dnsmasq forwards the probe names here, forwarding them back to
// 127.0.0.1 would loop.
func UpstreamResolvers(override []string) []string {
	if len(override) > 0 {
		return NormalizeUpstreams(override)
	}
	var candidates []string
	for _, path := range []string{"/etc/resolv.conf", "/run/systemd/resolve/resolv.conf"} {
		cfg, err := dns.ClientConfigFromFile(path)
		if err != nil {
			continue
		}
		for _, server := range cfg.Servers {
			candidates = append(candidates, net.JoinHostPort(server, cfg.Port))
		}
	}
	if gateway := defaultGateway(); gateway != "" {
		candidates = append(candidates, net.JoinHostPort(gateway, "53"))
	}
	return NormalizeUpstreams(candidates)
}

// NormalizeUpstreams fills in :53, drops loopback/unspecified entries and
// deduplicates while preserving order.
func NormalizeUpstreams(in []string) []string {
	seen := make(map[string]bool, len(in))
	out := make([]string, 0, len(in))
	for _, entry := range in {
		entry = strings.TrimSpace(entry)
		if entry == "" {
			continue
		}
		host, port, err := net.SplitHostPort(entry)
		if err != nil {
			host, port = entry, "53"
		}
		ip := net.ParseIP(host)
		if ip == nil || ip.IsLoopback() || ip.IsUnspecified() {
			continue
		}
		server := net.JoinHostPort(host, port)
		if seen[server] {
			continue
		}
		seen[server] = true
		out = append(out, server)
	}
	return out
}

// defaultGateway returns the IPv4 default route's gateway, if any.
func defaultGateway() string {
	out, err := exec.Command("ip", "-4", "route", "show", "default").Output()
	if err != nil {
		return ""
	}
	fields := strings.Fields(string(out))
	for i := 0; i+1 < len(fields); i++ {
		if fields[i] != "via" {
			continue
		}
		if ip := net.ParseIP(fields[i+1]); ip != nil && ip.To4() != nil {
			return fields[i+1]
		}
	}
	return ""
}
