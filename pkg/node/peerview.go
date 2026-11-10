// Package node is the runtime that ties the pieces together: it loads
// this device's identity, fetches network state from a coordination
// Source, resolves the role-scoped peer view, and programs WireGuard to
// match. See ARCHITECTURE.md.
package node

import (
	"fmt"
	"net"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"

	"ratlines/pkg/coord"
	"ratlines/pkg/mesh"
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
// resolve maps a device's endpoint string to an address; it returns nil
// when the endpoint is unknown or unresolvable, and the peer is then
// added without an endpoint (it can still dial in, and WireGuard keeps
// any endpoint it already learned). A nil resolve accepts only literal
// "ip:port" endpoints and does no DNS.
func BuildPeers(n coord.Network, self string, resolve func(endpoint string) *net.UDPAddr) ([]mesh.Peer, error) {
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
		return nil, fmt.Errorf("node: this device (%q) has been revoked", self)
	}

	peers := make([]mesh.Peer, 0, len(n.Devices))
	for _, d := range n.Devices {
		if d.Name == self {
			continue
		}
		if n.IsRevoked(d.PublicKey) {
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

		var endpoint *net.UDPAddr
		if d.Endpoint != "" {
			endpoint = resolve(d.Endpoint)
		}

		peers = append(peers, mesh.Peer{
			PublicKey:  key,
			Endpoint:   endpoint,
			AllowedIPs: []net.IPNet{allowed},
		})
	}
	return peers, nil
}

// AllowedSources returns the mesh IPs of peers whose roles grant them
// permission to reach this device. These are the peers that should be
// allowed to send traffic to us — the rest have tunnels only because
// we can reach them, not the other way around.
func AllowedSources(n coord.Network, self string) []net.IP {
	me, ok := n.Device(self)
	if !ok {
		return nil
	}

	var allowed []net.IP
	for _, d := range n.Devices {
		if d.Name == self || n.IsRevoked(d.PublicKey) {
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
