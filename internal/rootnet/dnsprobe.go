package rootnet

import (
	"fmt"
	"net"
	"strings"
	"time"

	"github.com/miekg/dns"
)

// Probe DNS responder (TeslaWifiProbe.kt): bind an unprivileged UDP :15353,
// answer the Tesla ConnMan probe domains with the shared address, and
// forward everything else to real upstream resolvers.

const dnsProbePort = 15353

// ProbeHosts are the domains the car's ConnMan checks.
var ProbeHosts = []string{
	"connman.vn.cloud.tesla.cn",
	"connman.vn.cloud.tesla.com",
	"connman.vn.tesla.services",
}

// IsProbeHost reports whether the (lowercased, dot-trimmed) name is a probe.
func IsProbeHost(name string) bool {
	name = strings.TrimSuffix(strings.ToLower(name), ".")
	for _, h := range ProbeHosts {
		if name == h {
			return true
		}
	}
	return false
}

// ProbeDns answers probe queries and forwards the rest.
type ProbeDns struct {
	Address  string   // the A record served for probe hosts
	Upstream []string // upstream resolver host:port list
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
	if !IsProbeHost(name) {
		return p.forward(r)
	}
	m := new(dns.Msg)
	m.SetReply(r)
	m.RecursionAvailable = true
	if q.Qtype == dns.TypeA {
		ip := net.ParseIP(p.Address)
		if v4 := ip.To4(); v4 != nil {
			m.Answer = append(m.Answer, &dns.A{
				Hdr: dns.RR_Header{Name: q.Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60},
				A:   v4,
			})
		}
	}
	// AAAA and every other type: NOERROR with zero answers so the client
	// falls back to A (TeslaWifiProbe.kt).
	return m
}

// forward relays the query to the upstream resolvers with a shared 2 s
// budget and a 300 ms floor per server (TeslaWifiProbe.forward).
func (p *ProbeDns) forward(r *dns.Msg) *dns.Msg {
	if len(p.Upstream) == 0 {
		return p.servfail(r)
	}
	remaining := 2 * time.Second
	for i, server := range p.Upstream {
		serversLeft := len(p.Upstream) - i
		timeout := remaining / time.Duration(serversLeft)
		if timeout < 300*time.Millisecond {
			timeout = 300 * time.Millisecond
		}
		client := &dns.Client{Net: "udp", Timeout: timeout}
		reply, _, err := client.Exchange(r, server)
		remaining -= timeout
		if err == nil && reply != nil && len(reply.Answer) >= 0 && reply.Rcode == dns.RcodeSuccess {
			// Accept only replies matching the transaction id.
			if reply.Id == r.Id {
				return reply
			}
		}
	}
	return p.servfail(r)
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

// StartProbeServer binds the DNS responder on 0.0.0.0:port.
func StartProbeServer(address string, upstream []string, port int) (*ProbeServer, error) {
	probe := &ProbeDns{Address: address, Upstream: upstream}
	server := &dns.Server{
		Addr:    fmt.Sprintf("0.0.0.0:%d", port),
		Net:     "udp",
		Handler: dns.HandlerFunc(probe.Handle),
	}
	go func() { _ = server.ListenAndServe() }()
	// Wait briefly for the socket.
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		conn, err := net.DialTimeout("udp", fmt.Sprintf("127.0.0.1:%d", port), 200*time.Millisecond)
		if err == nil {
			_ = conn.Close()
			return &ProbeServer{server: server, addr: fmt.Sprintf("0.0.0.0:%d", port)}, nil
		}
		time.Sleep(50 * time.Millisecond)
	}
	_ = server.Shutdown()
	return nil, fmt.Errorf("probe dns: failed to bind :%d", port)
}

// Stop shuts the responder down.
func (s *ProbeServer) Stop() { _ = s.server.Shutdown() }

// UpstreamFromResolvConf reads the system resolver list.
func UpstreamFromResolvConf() []string {
	cfg, err := dns.ClientConfigFromFile("/etc/resolv.conf")
	if err != nil {
		return nil
	}
	var out []string
	for _, s := range cfg.Servers {
		port := cfg.Port
		out = append(out, net.JoinHostPort(s, port))
	}
	return out
}
