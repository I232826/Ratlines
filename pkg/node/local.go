package node

import (
	"net"
	"net/netip"
	"strconv"

	"github.com/I232826/Ratlines/pkg/coord"
)

// localPrefixes returns this host's IPv4 LAN networks (address plus
// prefix), skipping loopback, link-local, down interfaces, and the mesh
// interface itself.
func localPrefixes(skipIface string) []netip.Prefix {
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil
	}
	var out []netip.Prefix
	for _, ifc := range ifaces {
		if ifc.Name == skipIface || ifc.Flags&net.FlagUp == 0 || ifc.Flags&net.FlagLoopback != 0 {
			continue
		}
		addrs, err := ifc.Addrs()
		if err != nil {
			continue
		}
		for _, a := range addrs {
			ipn, ok := a.(*net.IPNet)
			if !ok {
				continue
			}
			ip, ok := netip.AddrFromSlice(ipn.IP)
			if !ok {
				continue
			}
			ip = ip.Unmap()
			if !ip.Is4() || ip.IsLoopback() || ip.IsLinkLocalUnicast() {
				continue
			}
			ones, _ := ipn.Mask.Size()
			out = append(out, netip.PrefixFrom(ip, ones))
		}
	}
	return out
}

// localEndpoints turns local prefixes into announceable ip:port strings.
func localEndpoints(prefixes []netip.Prefix, port int) []string {
	out := make([]string, 0, len(prefixes))
	for _, p := range prefixes {
		out = append(out, net.JoinHostPort(p.Addr().String(), strconv.Itoa(port)))
	}
	return out
}

// chooseEndpoint picks the address to dial peer d at. When both devices
// sit behind the same NAT (same public IP) and one of d's LAN addresses
// is on a network this device is also on, the LAN address is used: many
// routers won't hairpin traffic to their own public IP. The subnet check
// matters because countless home LANs share the same private range, so a
// LAN address alone says nothing about being on *this* LAN.
func chooseEndpoint(me, d coord.Device, localNets []netip.Prefix) string {
	if d.LAN != "" {
		return d.LAN // known, not guessed
	}
	if len(d.LocalEndpoints) > 0 && sameHost(me.Endpoint, d.Endpoint) {
		for _, le := range d.LocalEndpoints {
			ap, err := netip.ParseAddrPort(le)
			if err != nil {
				continue
			}
			for _, p := range localNets {
				if p.Masked().Contains(ap.Addr()) {
					return le
				}
			}
		}
	}
	return d.Endpoint
}

func sameHost(a, b string) bool {
	if a == "" || b == "" {
		return false
	}
	ha, _, errA := net.SplitHostPort(a)
	hb, _, errB := net.SplitHostPort(b)
	return errA == nil && errB == nil && ha == hb
}
