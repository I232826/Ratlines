// Package node is the runtime that ties the pieces together: it loads
// this device's identity, fetches network state from a coordination
// Source, resolves the role-scoped peer view, and programs WireGuard to
// match. See ARCHITECTURE.md.
package node

import (
	"errors"
	"fmt"
	"net"
	"net/netip"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"

	"github.com/I232826/Ratlines/pkg/coord"
	"github.com/I232826/Ratlines/pkg/mesh"
	"github.com/I232826/Ratlines/pkg/roles"
)

// BuildPeers computes the WireGuard peers this device should have, given
// the network state it received and its own device name.
//
// The coordinator already filters state per device, but this re-applies
// the role check locally rather than trusting whatever arrived over the
// wire: a compromised or buggy coordinator should not be able to induce
// a node into peering with devices its roles disallow. Revoked keys are
// likewise dropped here regardless of what the coordinator sent.
//
// A tunnel is built when either device may reach the other, since a
// WireGuard tunnel needs both ends to hold the other's key — see
// coord.CanShareTunnel.
//
// The zero PeerOptions accepts only literal "ip:port" endpoints, does no
// DNS, and never prefers LAN addresses.
func BuildPeers(n coord.Network, self string, opts PeerOptions) ([]mesh.Peer, error) {
	resolve := opts.Resolve
	if resolve == nil {
		resolve = func(ep string) *net.UDPAddr {
			addr, _ := literalEndpoint(ep)
			return addr
		}
	}
	me, ok := n.Device(self)
	if !ok {
		return nil, fmt.Errorf("node: this device (%q) is not present in network state", self)
	}
	if n.IsRevoked(me.PublicKey) {
		return nil, fmt.Errorf("%w: this device (%q) has been revoked", ErrCutOff, self)
	}
	if n.IsQuarantined(me.PublicKey) {
		return nil, fmt.Errorf("%w: this device (%q) is quarantined until an admin restores it", ErrCutOff, self)
	}

	peers := make([]mesh.Peer, 0, len(n.Devices))
	for _, d := range n.Devices {
		if d.Name == self {
			continue
		}
		if n.IsCutOff(d.PublicKey) {
			continue
		}
		if !coord.CanShareTunnel(n.Policy, me, d) {
			continue
		}

		key, err := wgtypes.ParseKey(d.PublicKey)
		if err != nil {
			return nil, fmt.Errorf("node: peer %q has unparseable public key: %w", d.Name, err)
		}

		ip := net.ParseIP(d.MeshIP)
		if ip == nil {
			return nil, fmt.Errorf("node: peer %q has invalid mesh IP %q", d.Name, d.MeshIP)
		}
		// Route only that peer's own mesh address through the tunnel to
		// it — a /32 (or /128) per peer, so no peer can claim traffic
		// destined for the rest of the mesh.
		allowed := hostRoute(ip)
		// Shares this device uses through that peer: their addresses (and an
		// exit's 0.0.0.0/0, only for the one exit chosen) go into the tunnel
		// to it too. Nothing else does: split tunnel.
		extra := []net.IPNet{allowed}
		for _, s := range n.Policy.SharesFor(me.Member(), n.OwnerOf) {
			if s.Via != d.Name || (s.Kind == roles.ShareExit && s.Name != opts.Exit) {
				continue
			}
			pf := s.Prefix()
			extra = append(extra, net.IPNet{IP: pf.Addr().AsSlice(), Mask: net.CIDRMask(pf.Bits(), 32)})
		}

		var endpoint *net.UDPAddr
		if ep := chooseEndpoint(me, d, opts.LocalNets); ep != "" {
			endpoint = resolve(ep)
		}

		peers = append(peers, mesh.Peer{
			PublicKey:  key,
			Endpoint:   endpoint,
			AllowedIPs: extra,
			Move:       d.LAN != "" && endpoint != nil,
			Quiet:      (me.Quiet || d.Quiet) && (me.Owner == "" || me.Owner != d.Owner),
		})
	}
	// Handed-out configs for shares this device is the gateway for: plain
	// WireGuard peers, dialling in, allowed only their own address.
	for _, h := range n.Policy.HandoutsVia(self) {
		key, err := wgtypes.ParseKey(h.PublicKey)
		if err != nil {
			continue
		}
		a, err := netip.ParseAddr(h.Address)
		if err != nil {
			continue
		}
		peers = append(peers, mesh.Peer{PublicKey: key, AllowedIPs: []net.IPNet{{IP: a.AsSlice(), Mask: net.CIDRMask(32, 32)}}, DialIn: true})
	}
	return peers, nil
}

// ErrCutOff means this device itself is revoked or quarantined: it must
// hold no tunnels at all.
var ErrCutOff = errors.New("node: cut off")

// PeerOptions controls how BuildPeers picks and resolves endpoints.
type PeerOptions struct {
	// Resolve maps an endpoint string to an address, or nil when it is
	// unknown or unresolvable; the peer is then added without an
	// endpoint (it can still dial in, and WireGuard keeps any endpoint
	// it already learned).
	Resolve func(endpoint string) *net.UDPAddr
	// LocalNets are this device's LAN networks, used to prefer a peer's
	// LAN address when both sit behind the same NAT.
	LocalNets []netip.Prefix
	// Exit is the exit share (by name) this device sends its internet
	// traffic through, if any.
	Exit string
}

// AllowedSources returns the mesh IPs of peers whose roles grant them
// permission to reach this device. These are the peers that should be
// allowed to send traffic to us — the rest have tunnels only because
// we can reach them, not the other way around.
// ShareRoutes are the prefixes this device sends into the mesh for the
// shares it uses (not counting an exit's default route).
func ShareRoutes(n coord.Network, self string) []netip.Prefix {
	me, ok := n.Device(self)
	if !ok {
		return nil
	}
	var out []netip.Prefix
	for _, s := range n.Policy.SharesFor(me.Member(), n.OwnerOf) {
		if s.Kind == roles.ShareExit {
			continue
		}
		if gw, ok := n.Device(s.Via); ok && !n.IsCutOff(gw.PublicKey) {
			out = append(out, s.Prefix())
		}
	}
	// Devices of a federated network live in its mesh range: route each.
	for _, d := range n.Devices {
		if d.Network != "" && d.Network != me.Network {
			if a, err := netip.ParseAddr(d.MeshIP); err == nil {
				out = append(out, netip.PrefixFrom(a, a.BitLen()))
			}
		}
	}
	// A gateway with handed-out clients routes replies back to them.
	if len(n.Policy.HandoutsVia(self)) > 0 {
		out = append(out, roles.HandoutNet)
	}
	return out
}

// ShareUsers maps each share this device is the gateway for to the mesh
// addresses of the devices allowed to use it.
func ShareUsers(n coord.Network, self string) ([]roles.Netshare, map[string][]net.IP) {
	shares := n.Policy.SharesVia(self)
	users := map[string][]net.IP{}
	for _, s := range shares {
		for _, d := range n.Devices {
			if d.Name == self || n.IsCutOff(d.PublicKey) || !n.Policy.ShareUsable(s, d.Member(), n.OwnerOf(self)) {
				continue
			}
			if ip := net.ParseIP(d.MeshIP); ip != nil {
				users[s.Name] = append(users[s.Name], ip)
			}
		}
	}
	for _, h := range n.Policy.HandoutsVia(self) {
		if ip := net.ParseIP(h.Address); ip != nil {
			users[h.Share] = append(users[h.Share], ip)
		}
	}
	return shares, users
}

func AllowedSources(n coord.Network, self string) []net.IP {
	me, ok := n.Device(self)
	if !ok {
		return nil
	}

	var allowed []net.IP
	for _, d := range n.Devices {
		if d.Name == self || n.IsCutOff(d.PublicKey) {
			continue
		}
		if n.Policy.Resolve(d.Roles).CanReachDevice(me.Roles) {
			ip := net.ParseIP(d.MeshIP)
			if ip != nil {
				allowed = append(allowed, ip)
			}
		}
	}
	return allowed
}

// hostRoute returns the single-address network containing ip.
func hostRoute(ip net.IP) net.IPNet {
	if v4 := ip.To4(); v4 != nil {
		return net.IPNet{IP: v4, Mask: net.CIDRMask(32, 32)}
	}
	return net.IPNet{IP: ip, Mask: net.CIDRMask(128, 128)}
}
