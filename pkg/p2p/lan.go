package p2p

import (
	"net"
	"net/netip"
	"slices"
	"strconv"
	"sync"
	"time"

	manet "github.com/multiformats/go-multiaddr/net"
)

// Being on the same network: the connection to a device is authenticated,
// so if it runs to an address on one of this device's own networks, that
// device is there. (An address alone says nothing: countless homes use the
// same ones.) Its WireGuard is reached there too, whatever way out to the
// internet either of them uses, a VPN's for one.

var lanNets struct {
	sync.Mutex
	at   time.Time
	nets []netip.Prefix
}

// ownNets are the networks this device is on, tunnels aside.
func ownNets() []netip.Prefix {
	lanNets.Lock()
	defer lanNets.Unlock()
	if time.Since(lanNets.at) < 10*time.Second {
		return lanNets.nets
	}
	lanNets.at, lanNets.nets = time.Now(), nil
	ifs, err := net.Interfaces()
	if err != nil {
		return nil
	}
	for _, i := range ifs {
		if i.Flags&net.FlagUp == 0 || i.Flags&(net.FlagLoopback|net.FlagPointToPoint) != 0 {
			continue
		}
		addrs, _ := i.Addrs()
		for _, a := range addrs {
			n, ok := a.(*net.IPNet)
			if !ok {
				continue
			}
			ip, ok := netip.AddrFromSlice(n.IP)
			if ip = ip.Unmap(); !ok || ip.IsLinkLocalUnicast() || ip.IsLoopback() {
				continue
			}
			ones, _ := n.Mask.Size()
			lanNets.nets = append(lanNets.nets, netip.PrefixFrom(ip, ones).Masked())
		}
	}
	return lanNets.nets
}

// lanAddr is the best of the addresses peers are connected at that lie on
// one of nets: a home network's own before one from the provider.
func lanAddr(remotes []netip.Addr, nets []netip.Prefix) (netip.Addr, bool) {
	var on []netip.Addr
	for _, a := range remotes {
		if slices.ContainsFunc(nets, func(p netip.Prefix) bool { return p.Contains(a) && a != p.Addr() }) {
			on = append(on, a)
		}
	}
	rank := func(a netip.Addr) int {
		switch {
		case a.Is4() && a.IsPrivate():
			return 0
		case a.IsPrivate():
			return 1
		}
		return 2
	}
	slices.SortFunc(on, func(a, b netip.Addr) int {
		if r := rank(a) - rank(b); r != 0 {
			return r
		}
		return a.Compare(b)
	})
	if len(on) == 0 {
		return netip.Addr{}, false
	}
	return on[0], true
}

// lanEndpoint is where rec's device is on this device's own network ("":
// not there, or not known).
func (g *Gossip) lanEndpoint(rec Record) string {
	id, ok := peerIDOf(rec)
	if !ok || rec.ListenPort <= 0 || rec.ListenPort > 65535 {
		return ""
	}
	var at []netip.Addr
	for _, c := range g.node.Host().Network().ConnsToPeer(id) {
		if c.Stat().Limited || onMesh(c.RemoteMultiaddr()) {
			continue
		}
		ip, err := manet.ToIP(c.RemoteMultiaddr())
		if err != nil {
			continue
		}
		if a, ok := netip.AddrFromSlice(ip); ok {
			at = append(at, a.Unmap())
		}
	}
	if len(at) == 0 {
		return ""
	}
	a, ok := lanAddr(at, ownNets())
	if !ok {
		return ""
	}
	return net.JoinHostPort(a.String(), strconv.Itoa(rec.ListenPort))
}
