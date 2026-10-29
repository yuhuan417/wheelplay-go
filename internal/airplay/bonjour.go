package airplay

import (
	"fmt"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/miekg/dns"
)

// CarPlay Bonjour publication and discovery (CarPlayBonjour.kt), built on
// github.com/miekg/dns for the DNS-SD wire format.
//
// The accessory publishes `_airplay._tcp` with the TXT record set below and
// listens for the phone's `_carplay-ctrl._tcp` service, validating it with an
// HTTP probe before handing the endpoint to the controller.

const (
	airplayServiceType    = "_airplay._tcp"
	carplayControlService = "_carplay-ctrl._tcp"
	mdnsAddr              = "224.0.0.251:5353"
	bonjourWorkerPoll     = 500 * time.Millisecond
	probeConnectTimeout   = 3 * time.Second
	probeReadTimeout      = 3 * time.Second
)

// BonjourEndpoint is a resolved phone control endpoint.
type BonjourEndpoint struct {
	ServiceName string
	Host        string
	Port        int
	BluetoothID string
}

// AirPlayTxtRecords builds the published TXT record set.
func AirPlayTxtRecords(cfg *Config, identity *Identity) []string {
	return []string{
		"deviceid=" + cfg.DeviceID,
		"features=0x44540380,0x61",
		"flags=0x4",
		"model=" + cfg.Model,
		"srcvers=" + cfg.SourceVersion,
		"protovers=1.1",
		"pi=" + identity.PairingID,
		"pk=" + identity.PublicKeyHex(),
	}
}

// Bonjour publishes the accessory services and discovers the phone's control
// service on one multicast socket.
type Bonjour struct {
	cfg      *Config
	identity *Identity
	iface    *net.Interface

	mu         sync.Mutex
	events     []string
	discovered map[string]BonjourEndpoint
	stop       chan struct{}
	once       sync.Once
	conn       *net.UDPConn
}

// NewBonjour creates the publisher/discoverer bound to one interface.
func NewBonjour(cfg *Config, identity *Identity, iface *net.Interface) *Bonjour {
	return &Bonjour{
		cfg:        cfg,
		identity:   identity,
		iface:      iface,
		discovered: make(map[string]BonjourEndpoint),
		stop:       make(chan struct{}),
	}
}

// Start binds the multicast socket and runs the responder/querier loops.
func (b *Bonjour) Start() error {
	addr := &net.UDPAddr{IP: net.IPv4(224, 0, 0, 251), Port: 5353}
	conn, err := net.ListenMulticastUDP("udp4", b.iface, addr)
	if err != nil {
		return fmt.Errorf("bonjour: %w", err)
	}
	b.conn = conn
	go b.respondLoop()
	go b.discoverLoop()
	return nil
}

// Events drains accumulated diagnostic events.
func (b *Bonjour) Events() []string {
	b.mu.Lock()
	defer b.mu.Unlock()
	out := b.events
	b.events = nil
	return out
}

// Discovered returns a snapshot of discovered phone endpoints.
func (b *Bonjour) Discovered() []BonjourEndpoint {
	b.mu.Lock()
	defer b.mu.Unlock()
	out := make([]BonjourEndpoint, 0, len(b.discovered))
	for _, e := range b.discovered {
		out = append(out, e)
	}
	return out
}

func (b *Bonjour) log(format string, args ...any) {
	b.mu.Lock()
	b.events = append(b.events, fmt.Sprintf(format, args...))
	b.mu.Unlock()
}

// handleQuery answers PTR/SRV/TXT/A queries for our services with
// miekg/dns record types; announcements are consumed separately.
func (b *Bonjour) handleQuery(query *dns.Msg) *dns.Msg {
	if query.Response {
		b.handleAnnouncement(query)
		return nil
	}
	resp := new(dns.Msg)
	resp.SetReply(query)
	resp.Authoritative = true
	instance := dns.Fqdn(b.cfg.DeviceName + "." + airplayServiceType)
	service := dns.Fqdn(airplayServiceType)
	host := dns.Fqdn(b.cfg.DeviceName + ".local")

	for _, q := range query.Question {
		if q.Qclass != dns.ClassINET {
			continue
		}
		switch {
		case q.Name == service && q.Qtype == dns.TypePTR:
			resp.Answer = append(resp.Answer, &dns.PTR{
				Hdr: dns.RR_Header{Name: service, Rrtype: dns.TypePTR, Class: dns.ClassINET, Ttl: 4500},
				Ptr: instance,
			})
		case q.Name == instance && q.Qtype == dns.TypeSRV:
			resp.Answer = append(resp.Answer, &dns.SRV{
				Hdr:      dns.RR_Header{Name: instance, Rrtype: dns.TypeSRV, Class: dns.ClassINET | 1<<15, Ttl: 120},
				Priority: 0, Weight: 0, Port: uint16(b.cfg.Port), Target: host,
			})
		case q.Name == instance && q.Qtype == dns.TypeTXT:
			txt := &dns.TXT{
				Hdr: dns.RR_Header{Name: instance, Rrtype: dns.TypeTXT, Class: dns.ClassINET | 1<<15, Ttl: 4500},
			}
			txt.Txt = AirPlayTxtRecords(b.cfg, b.identity)
			resp.Answer = append(resp.Answer, txt)
		case q.Name == host && q.Qtype == dns.TypeA:
			for _, ip := range interfaceIPs(b.iface) {
				if v4 := ip.To4(); v4 != nil {
					resp.Answer = append(resp.Answer, &dns.A{
						Hdr: dns.RR_Header{Name: host, Rrtype: dns.TypeA, Class: dns.ClassINET | 1<<15, Ttl: 120},
						A:   v4,
					})
				}
			}
		}
	}
	if len(resp.Answer) == 0 {
		return nil
	}
	return resp
}

func interfaceIPs(iface *net.Interface) []net.IP {
	if iface == nil {
		return nil
	}
	addrs, err := iface.Addrs()
	if err != nil {
		return nil
	}
	var out []net.IP
	for _, a := range addrs {
		if ipn, ok := a.(*net.IPNet); ok {
			out = append(out, ipn.IP)
		} else if ip, ok := a.(*net.IPAddr); ok {
			out = append(out, ip.IP)
		}
	}
	return out
}

// handleAnnouncement records the phone's _carplay-ctrl._tcp records.
func (b *Bonjour) handleAnnouncement(msg *dns.Msg) {
	for _, rr := range msg.Answer {
		switch r := rr.(type) {
		case *dns.PTR:
			if r.Hdr.Name == dns.Fqdn(carplayControlService) {
				b.mu.Lock()
				_, known := b.discovered[r.Ptr]
				b.mu.Unlock()
				if !known {
					b.log("bonjour: discovered %s", r.Ptr)
					// Resolve SRV/TXT with a multicast query.
					q := new(dns.Msg)
					q.SetQuestion(r.Ptr, dns.TypeSRV)
					q.SetQuestion(r.Ptr, dns.TypeTXT)
					b.sendQuery(q)
				}
			}
		case *dns.SRV:
			if strings.HasSuffix(r.Hdr.Name, carplayControlService+".") {
				ep := BonjourEndpoint{ServiceName: r.Hdr.Name, Host: strings.TrimSuffix(r.Target, "."), Port: int(r.Port)}
				b.mu.Lock()
				b.discovered[r.Hdr.Name] = ep
				b.mu.Unlock()
				b.log("bonjour: resolved %s %s:%d", r.Hdr.Name, ep.Host, ep.Port)
			}
		case *dns.TXT:
			if strings.HasSuffix(r.Hdr.Name, carplayControlService+".") {
				for _, kv := range r.Txt {
					if strings.HasPrefix(kv, "id=") {
						b.mu.Lock()
						if ep, ok := b.discovered[r.Hdr.Name]; ok {
							ep.BluetoothID = strings.TrimPrefix(kv, "id=")
							b.discovered[r.Hdr.Name] = ep
						}
						b.mu.Unlock()
					}
				}
			}
		}
	}
}

func (b *Bonjour) sendQuery(q *dns.Msg) {
	target := &net.UDPAddr{IP: net.IPv4(224, 0, 0, 251), Port: 5353}
	packed, err := q.Pack()
	if err != nil {
		return
	}
	_, _ = b.conn.WriteToUDP(packed, target)
}

// respondLoop answers queries and ingests announcements.
func (b *Bonjour) respondLoop() {
	buf := make([]byte, 1500)
	for {
		n, from, err := b.conn.ReadFromUDP(buf)
		if err != nil {
			return
		}
		msg := new(dns.Msg)
		if err := msg.Unpack(buf[:n]); err != nil {
			continue
		}
		if resp := b.handleQuery(msg); resp != nil {
			packed, err := resp.Pack()
			if err == nil {
				_, _ = b.conn.WriteToUDP(packed, from)
			}
		}
	}
}

// discoverLoop polls for the phone's _carplay-ctrl._tcp announcements.
func (b *Bonjour) discoverLoop() {
	ticker := time.NewTicker(bonjourWorkerPoll)
	defer ticker.Stop()
	for {
		select {
		case <-b.stop:
			return
		case <-ticker.C:
			q := new(dns.Msg)
			q.SetQuestion(dns.Fqdn(carplayControlService), dns.TypePTR)
			b.sendQuery(q)
		}
	}
}

// ConnectProbe validates the phone's control port with the CarPlay HTTP
// probe (CarPlayBonjourProtocol.connectProbeRequest).
func ConnectProbe(endpoint BonjourEndpoint, deviceID, sourceVersion string) (string, error) {
	host := endpoint.Host
	if strings.Contains(host, ":") && !strings.HasPrefix(host, "[") {
		host = "[" + host + "]"
	}
	var req strings.Builder
	req.WriteString("GET /ctrl-int/1/connect HTTP/1.1\r\n")
	req.WriteString("Host: " + host)
	if endpoint.Port != 80 {
		req.WriteString(":" + strconv.Itoa(endpoint.Port))
	}
	req.WriteString("\r\n")
	req.WriteString("User-Agent: AirPlay/" + sourceVersion + "\r\n")
	req.WriteString("AirPlay-Receiver-Device-ID: " + strings.ReplaceAll(deviceID, ":", "") + "\r\n")
	req.WriteString("Connection: close\r\n\r\n")

	addr := net.JoinHostPort(endpoint.Host, strconv.Itoa(endpoint.Port))
	conn, err := net.DialTimeout("tcp", addr, probeConnectTimeout)
	if err != nil {
		return "", err
	}
	defer conn.Close()
	_ = conn.SetReadDeadline(time.Now().Add(probeReadTimeout))
	if _, err := conn.Write([]byte(req.String())); err != nil {
		return "", err
	}
	buf := make([]byte, 256)
	n, err := conn.Read(buf)
	if err != nil && n == 0 {
		return "", err
	}
	line := string(buf[:n])
	if idx := strings.IndexByte(line, '\n'); idx >= 0 {
		line = line[:idx]
	}
	return strings.TrimSpace(line), nil
}

// Stop terminates the loops.
func (b *Bonjour) Stop() {
	b.once.Do(func() {
		close(b.stop)
		if b.conn != nil {
			_ = b.conn.Close()
		}
	})
}
