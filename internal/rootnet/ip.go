package rootnet

import (
	"fmt"
	"net"
	"strconv"
	"strings"
)

// parseSubnet splits "a.b.c.d/p".
func parseSubnet(s string) (net.IP, int, bool) {
	ip, ipnet, err := net.ParseCIDR(s)
	if err != nil {
		return nil, 0, false
	}
	prefix, _ := ipnet.Mask.Size()
	if prefix < 1 || prefix > 32 {
		return nil, 0, false
	}
	return ip.To4(), prefix, true
}

func parseIP(s string) (net.IP, bool) {
	ip := net.ParseIP(s)
	if ip == nil {
		return nil, false
	}
	v4 := ip.To4()
	if v4 == nil {
		return nil, false
	}
	return v4, true
}

// networkAddress returns the base address of the subnet.
func networkAddress(ip net.IP, prefix int) string {
	mask := net.CIDRMask(prefix, 32)
	base := ip.To4().Mask(mask)
	return base.String()
}

// ListInterfaces enumerates non-loopback, up IPv4 interfaces with their
// subnets, used to discover hotspot downstreams.
type InterfaceInfo struct {
	Name    string
	Index   int
	Address string // a.b.c.d (first IPv4)
	Subnet  string // a.b.c.d/p
	Up      bool
}

func ListInterfaces() []InterfaceInfo {
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil
	}
	var out []InterfaceInfo
	for _, iface := range ifaces {
		if iface.Flags&net.FlagLoopback != 0 || iface.Flags&net.FlagUp == 0 {
			continue
		}
		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}
		for _, addr := range addrs {
			ipnet, ok := addr.(*net.IPNet)
			if !ok {
				continue
			}
			v4 := ipnet.IP.To4()
			if v4 == nil {
				continue
			}
			prefix, _ := ipnet.Mask.Size()
			if prefix < 1 || prefix > 32 {
				continue
			}
			out = append(out, InterfaceInfo{
				Name:    iface.Name,
				Index:   iface.Index,
				Address: v4.String(),
				Subnet:  fmt.Sprintf("%s/%d", networkAddress(v4, prefix), prefix),
				Up:      true,
			})
			break // first IPv4 per interface
		}
	}
	return out
}

// parseU16 parses a 16-bit decimal.
func parseU16(s string) (uint16, bool) {
	v, err := strconv.ParseUint(strings.TrimSpace(s), 10, 16)
	if err != nil {
		return 0, false
	}
	return uint16(v), true
}
