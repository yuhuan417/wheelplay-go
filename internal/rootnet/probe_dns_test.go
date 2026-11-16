package rootnet

import (
	"net"
	"testing"
	"time"

	"github.com/miekg/dns"
)

// upstreamServer starts a UDP DNS server that answers every A query with
// answerIP and every other type with NOERROR.
func upstreamServer(t *testing.T, answerIP string, rcode int) string {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	server := &dns.Server{
		PacketConn: pc,
		Handler: dns.HandlerFunc(func(w dns.ResponseWriter, r *dns.Msg) {
			m := new(dns.Msg)
			m.SetReply(r)
			m.Rcode = rcode
			if rcode == dns.RcodeSuccess && len(r.Question) == 1 && r.Question[0].Qtype == dns.TypeA {
				if ip := net.ParseIP(answerIP).To4(); ip != nil {
					m.Answer = append(m.Answer, &dns.A{
						Hdr: dns.RR_Header{Name: r.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60},
						A:   ip,
					})
				}
			}
			_ = w.WriteMsg(m)
		}),
	}
	go func() { _ = server.ActivateAndServe() }()
	t.Cleanup(func() { _ = server.Shutdown() })
	return pc.LocalAddr().String()
}

func probeQuery(name string) *dns.Msg {
	m := new(dns.Msg)
	m.SetQuestion(name, dns.TypeA)
	return m
}

func firstA(t *testing.T, msg *dns.Msg) string {
	t.Helper()
	if msg == nil || len(msg.Answer) == 0 {
		t.Fatalf("no answer: %+v", msg)
	}
	a, ok := msg.Answer[0].(*dns.A)
	if !ok {
		t.Fatalf("not an A record: %T", msg.Answer[0])
	}
	return a.A.String()
}

func TestProbeDnsAlwaysAnswersLocallyEvenWithUpstream(t *testing.T) {
	upstream := upstreamServer(t, "93.184.216.34", dns.RcodeSuccess)
	p := &ProbeDns{Upstream: []string{upstream}}
	for _, name := range []string{"www.baidu.cn.", "connman.vn.cloud.tesla.cn.", "captive.apple.com.", "connectivitycheck.gstatic.com."} {
		if got := firstA(t, p.Answer(probeQuery(name))); got != SharedAddress {
			t.Fatalf("%s local answer: %s", name, got)
		}
	}
}

func TestTeslaAccessDomainAlwaysUsesPublicAlias(t *testing.T) {
	// Even with an uplink, the AP-local access hostname must be intercepted
	// rather than resolved to the public DNSPod A record.
	upstream := upstreamServer(t, "93.184.216.34", dns.RcodeSuccess)
	p := &ProbeDns{
		AccessDomain: "car.example.com",
		Upstream:     []string{upstream},
	}
	if got := firstA(t, p.Answer(probeQuery("CAR.EXAMPLE.COM."))); got != AccessAddress {
		t.Fatalf("local access alias: %s", got)
	}
}

func TestProbeDnsForwardsOtherNames(t *testing.T) {
	upstream := upstreamServer(t, "203.0.113.9", dns.RcodeSuccess)
	p := &ProbeDns{Upstream: []string{upstream}}
	if got := firstA(t, p.Answer(probeQuery("example.com."))); got != "203.0.113.9" {
		t.Fatalf("forwarded answer: %s", got)
	}
}

func TestProbeDnsCountsProbeQueriesOnly(t *testing.T) {
	upstream := upstreamServer(t, "203.0.113.9", dns.RcodeSuccess)
	var count int64
	p := &ProbeDns{Upstream: []string{upstream}, Counter: &count}
	p.Answer(probeQuery("www.baidu.cn."))
	p.Answer(probeQuery("www.tesla.cn."))
	p.Answer(probeQuery("example.com."))
	if count != 2 {
		t.Fatalf("probe counter: %d", count)
	}
}

func TestProbeHostsCoverEveryCheckName(t *testing.T) {
	want := map[string]bool{
		"connman.vn.cloud.tesla.cn":     true,
		"www.baidu.cn":                  true,
		"www.qq.com":                    true,
		"www.tesla.cn":                  true,
		"connectivitycheck.gstatic.com": true,
		"captive.apple.com":             true,
	}
	for name := range want {
		if !IsProbeHost(name) {
			t.Fatalf("%s must be a probe host", name)
		}
	}
	if IsProbeHost("example.com") {
		t.Fatal("example.com must not be a probe host")
	}
}

func TestProbeServerBindsLoopbackAndAnswers(t *testing.T) {
	server, err := StartProbeServer(nil, "car.example.com", 0, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(server.Stop)
	host, _, err := net.SplitHostPort(server.addr)
	if err != nil || host != "127.0.0.1" {
		t.Fatalf("probe DNS must listen on loopback: %s (%v)", server.addr, err)
	}
	client := &dns.Client{Timeout: time.Second}
	reply, _, err := client.Exchange(probeQuery("car.example.com."), server.addr)
	if err != nil {
		t.Fatal(err)
	}
	if got := firstA(t, reply); got != AccessAddress {
		t.Fatalf("access domain must use the fixed AP-local alias: %s", got)
	}
}

func TestProbeServerReportsOccupiedPort(t *testing.T) {
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	port := pc.LocalAddr().(*net.UDPAddr).Port
	server, err := StartProbeServer(nil, "", port, nil)
	if err == nil {
		server.Stop()
		t.Fatal("occupied DNS port must report startup failure")
	}
}
