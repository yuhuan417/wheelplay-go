// Package probe holds the connectivity checks a Tesla (and its browser) makes
// and the answers served locally regardless of the box's uplink. Apple checks
// report no internet so the iPhone can use cellular while retaining CarPlay.
// The DNS responder (internal/rootnet) and HTTP listeners (internal/web) share
// the same host matching rules.
package probe

import (
	"net"
	"strings"
)

const (
	// StatusPath is ConnMan's documented status page; kept as a fallback for
	// requests that address the box by IP instead of by name.
	StatusPath = "/online/status.html"

	// ConnMan answers carry these headers, copied from the production servers.
	StatusHeader      = "X-ConnMan-Status"
	StatusHeaderValue = "online"
	CacheHeader       = "X-Cache"
	CacheHeaderValue  = "Hit from cloudfront"

	AppleHost     = "captive.apple.com"
	ApplePath     = "/hotspot-detect.html"
	ChromiumHost  = "connectivitycheck.gstatic.com"
)

// ConnmanHosts are the names Tesla's ConnMan builds probe.
var ConnmanHosts = []string{
	"connman.vn.cloud.tesla.cn",
	"connman.vn.cloud.tesla.com",
	"connman.vn.tesla.services",
}

// ExtraProbeHosts are the additional names a China-market car probes after
// ConnMan. Answering only ConnMan leaves the car convinced the Wi-Fi has no
// internet even though the status page is reachable.
var ExtraProbeHosts = []string{
	"www.baidu.cn",
	"www.baidu.com",
	"www.qq.com",
	"www.tesla.cn",
}

// ConnmanStatusBody is the exact 46-byte page served by /online/status.html,
// including the trailing blank line.
var ConnmanStatusBody = []byte("<html>\n<head>\n</head>\n<body>\n</body>\n</html>\n\n")

// OnlineBody is the short page served for the extra check names (matches the
// box implementation this logic came from).
var OnlineBody = []byte("<html><body>online</body></html>\n")

// Hosts returns every name answered locally, in a stable order.
func Hosts() []string {
	out := make([]string, 0, len(ConnmanHosts)+len(ExtraProbeHosts)+2)
	out = append(out, ConnmanHosts...)
	out = append(out, ExtraProbeHosts...)
	out = append(out, AppleHost)
	out = append(out, ChromiumHost)
	return out
}

// NormalizeHost lowercases a Host header and drops the port and a trailing dot.
func NormalizeHost(header string) string {
	host := strings.TrimSpace(header)
	if i := strings.IndexByte(host, ':'); i >= 0 {
		host = host[:i]
	}
	return strings.TrimSuffix(strings.ToLower(strings.TrimSpace(host)), ".")
}

// IsConnmanHost reports whether the name is one of the ConnMan probes.
func IsConnmanHost(name string) bool {
	name = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(name)), ".")
	for _, h := range ConnmanHosts {
		if name == h {
			return true
		}
	}
	return false
}

// IsProbeHost reports whether the name is answered locally. The name is
// normalized (case, trailing dot); a port is not part of a DNS name.
func IsProbeHost(name string) bool {
	name = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(name)), ".")
	if name == AppleHost || name == ChromiumHost {
		return true
	}
	for _, h := range ConnmanHosts {
		if name == h {
			return true
		}
	}
	for _, h := range ExtraProbeHosts {
		if name == h {
			return true
		}
	}
	return false
}

// Answer is one locally produced connectivity response.
type Answer struct {
	Status  int
	Body    []byte
	Connman bool
}

// HTTPAnswer returns the answer for a probe request, or false when the request
// is a normal page hit. Matching is by Host header on purpose: the car asks
// these names for any path, and a foreign page reads as a captive portal.
func HTTPAnswer(hostHeader, path string) (Answer, bool) {
	host := NormalizeHost(hostHeader)
	switch {
	case IsConnmanHost(host):
		return Answer{Status: 200, Body: ConnmanStatusBody, Connman: true}, true
	case host == AppleHost:
		clean := path
		if i := strings.IndexByte(clean, '?'); i >= 0 {
			clean = clean[:i]
		}
		if clean == ApplePath {
			return Answer{Status: 503}, true
		}
		return Answer{}, false
	case host == ChromiumHost:
		return Answer{Status: 204}, true
	case isExtraHost(host):
		return Answer{Status: 200, Body: OnlineBody}, true
	}
	if net.ParseIP(host) != nil && path == StatusPath {
		return Answer{Status: 200, Body: ConnmanStatusBody, Connman: true}, true
	}
	return Answer{}, false
}

func isExtraHost(name string) bool {
	for _, h := range ExtraProbeHosts {
		if name == h {
			return true
		}
	}
	return false
}
