package p2p

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/libp2p/go-libp2p/core/protocol"
	ma "github.com/multiformats/go-multiaddr"
	manet "github.com/multiformats/go-multiaddr/net"
)

// Meeting points: devices others find the network through, reachable
// from the internet (a router forwards a port to them). Their public
// address may change (most home connections get a new one now and then);
// with no domain to point at it, a meeting point asks its peers which
// address they see it at, announces it, and when it changes publishes
// that at once and dials everyone it knows, so the news spreads. The
// others keep every member's latest addresses (peers.go) and pass them on.

const whoamiProtocol = protocol.ID("/ratlines/whoami/1.0.0")

// testAnyAddr: tests in container networks, whose addresses are all
// private, count them as public.
var testAnyAddr = os.Getenv("RATLINES_TEST_PRIVATE_IS_PUBLIC") == "1"

// answerWhoami tells a peer the address its connection comes from.
func (n *Node) answerWhoami(s network.Stream) {
	defer s.Close()
	s.SetDeadline(time.Now().Add(10 * time.Second))
	fmt.Fprintln(s, s.Conn().RemoteMultiaddr().String())
}

// announced is what the host announces besides what it sees itself: the
// configured addresses, and the public one a meeting point learned.
type announced struct {
	mu     sync.Mutex
	fixed  []ma.Multiaddr
	public []ma.Multiaddr
}

func (a *announced) factory(as []ma.Multiaddr) []ma.Multiaddr {
	a.mu.Lock()
	defer a.mu.Unlock()
	out := append(append([]ma.Multiaddr(nil), a.public...), a.fixed...)
	for _, m := range as {
		if !onMesh(m) {
			out = append(out, m)
		}
	}
	return out
}

func (a *announced) setPublic(ip netip.Addr, port int) {
	proto := "ip4"
	if ip.Is6() {
		proto = "ip6"
	}
	m, err := ma.NewMultiaddr(fmt.Sprintf("/%s/%s/tcp/%d", proto, ip, port))
	if err != nil {
		return
	}
	a.mu.Lock()
	a.public = []ma.Multiaddr{m}
	// Configured public addresses of the same family are stale now.
	keep := a.fixed[:0]
	for _, f := range a.fixed {
		if v, err := manet.ToIP(f); err == nil && !v.IsPrivate() && !v.IsLoopback() && (v.To4() != nil) == ip.Is4() {
			continue
		}
		keep = append(keep, f)
	}
	a.fixed = keep
	a.mu.Unlock()
}

// MeetingPoint reports whether this node is one.
func (n *Node) MeetingPoint() bool { return n.meeting }

// PublicAddr is the public IPv4 address peers see this node at (a
// meeting point's; invalid if not known).
func (n *Node) PublicAddr() netip.Addr {
	n.pubMu.Lock()
	defer n.pubMu.Unlock()
	return n.public
}

// OnPublicAddr calls fn whenever the public address changes.
func (n *Node) OnPublicAddr(fn func(netip.Addr)) {
	n.pubMu.Lock()
	n.onPublic = append(n.onPublic, fn)
	n.pubMu.Unlock()
}

// trackPublicAddress asks peers (outside its own network) every minute
// which IPv4 address they see; when most agree on a new one, it becomes
// the announced address.
func (n *Node) trackPublicAddress(ctx context.Context, port int) {
	t := time.NewTicker(time.Minute)
	defer t.Stop()
	for {
		if ip, ok := n.askPublic(ctx); ok && ip != n.PublicAddr() {
			old := n.PublicAddr()
			n.ann.setPublic(ip, port)
			n.pubMu.Lock()
			n.public = ip
			fns := append([]func(netip.Addr){}, n.onPublic...)
			n.pubMu.Unlock()
			n.logger.Info("public address", "now", ip.String(), "was", old.String())
			for _, fn := range fns {
				fn(ip)
			}
			if old.IsValid() {
				// Changed: tell everyone it can reach, now.
				go n.dialKnown(ctx)
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// askPublic asks its peers connected from outside (each over its newest
// such connection: older ones may be dead after the address changed),
// at once.
func (n *Node) askPublic(ctx context.Context) (netip.Addr, bool) {
	newest := map[peer.ID]network.Conn{}
	for _, c := range n.host.Network().Conns() {
		if ip, err := manet.ToIP(c.RemoteMultiaddr()); err != nil || !outside(ip) {
			continue // a peer on the same LAN, or over the mesh, sees no public address
		}
		if o, ok := newest[c.RemotePeer()]; !ok || c.Stat().Opened.After(o.Stat().Opened) {
			newest[c.RemotePeer()] = c
		}
	}
	var mu sync.Mutex
	var wg sync.WaitGroup
	votes := map[netip.Addr]int{}
	asked := 0
	for id := range newest {
		if asked >= 12 {
			break
		}
		asked++
		wg.Add(1)
		go func(id peer.ID) {
			defer wg.Done()
			if ip, ok := n.whoami(ctx, id); ok {
				mu.Lock()
				votes[ip]++
				mu.Unlock()
			}
		}(id)
	}
	wg.Wait()
	type kv struct {
		ip netip.Addr
		n  int
	}
	var l []kv
	for ip, c := range votes {
		l = append(l, kv{ip, c})
	}
	sort.Slice(l, func(i, j int) bool { return l[i].n > l[j].n })
	if len(l) == 0 || (len(l) > 1 && l[0].n == l[1].n) {
		return netip.Addr{}, false
	}
	// One peer alone could be wrong (or lie): two have to agree, or the
	// one there is says the same a minute later.
	if l[0].n < 2 && n.PublicAddr().IsValid() {
		n.pubMu.Lock()
		again := n.pending == l[0].ip
		n.pending = l[0].ip
		n.pubMu.Unlock()
		if !again {
			return netip.Addr{}, false
		}
	}
	return l[0].ip, true
}

func (n *Node) whoami(ctx context.Context, id peer.ID) (netip.Addr, bool) {
	cctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	s, err := n.host.NewStream(cctx, id, whoamiProtocol)
	if err != nil {
		return netip.Addr{}, false
	}
	defer s.Close()
	s.SetDeadline(time.Now().Add(10 * time.Second))
	b, _ := io.ReadAll(io.LimitReader(s, 256))
	m, err := ma.NewMultiaddr(strings.TrimSpace(string(b)))
	if err != nil {
		return netip.Addr{}, false
	}
	ip, err := manet.ToIP(m)
	if err != nil {
		return netip.Addr{}, false
	}
	a, ok := netip.AddrFromSlice(ip)
	if !ok || !a.Unmap().Is4() || !outside(a.AsSlice()) {
		return netip.Addr{}, false
	}
	return a.Unmap(), true
}

func listenPort(listen []string) int {
	for _, l := range listen {
		if m, err := ma.NewMultiaddr(l); err == nil {
			if v, err := m.ValueForProtocol(ma.P_TCP); err == nil {
				var p int
				fmt.Sscan(v, &p)
				if p > 0 {
					return p
				}
			}
		}
	}
	return 4001
}

// meshRanges are the networks' own addresses and their local ranges
// (10.44.0.0/16, 10.101.0.0/16, …): connections over the mesh say
// nothing about the public address.
var meshRanges = []netip.Prefix{netip.MustParsePrefix("10.44.0.0/16"), netip.MustParsePrefix("10.96.0.0/12")}

// outside: an address from beyond this machine's own networks.
func outside(ip net.IP) bool {
	a, ok := netip.AddrFromSlice(ip)
	if !ok {
		return false
	}
	a = a.Unmap()
	for _, p := range meshRanges {
		if p.Contains(a) {
			return false
		}
	}
	if a.IsLoopback() || a.IsLinkLocalUnicast() || a.IsUnspecified() {
		return false
	}
	return testAnyAddr || !a.IsPrivate()
}

// onMesh: an address inside the mesh. libp2p finds the mesh's devices, so
// it doesn't run over the mesh: if that broke, so would finding them.
func onMesh(m ma.Multiaddr) bool {
	ip, err := manet.ToIP(m)
	if err != nil {
		return false
	}
	a, ok := netip.AddrFromSlice(ip)
	if !ok {
		return false
	}
	for _, p := range meshRanges {
		if p.Contains(a.Unmap()) {
			return true
		}
	}
	return false
}
