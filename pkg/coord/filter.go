package coord

import (
	"time"

	"github.com/I232826/ratlines/pkg/roles"
)

// FilterFor reduces the network state to what the named device is
// allowed to know: itself, plus the devices it shares a tunnel with.
// This is the blast-radius control from ARCHITECTURE.md §4 — a
// compromised device cannot enumerate keys or endpoints for peers
// outside its own role scope, because it was never sent them.
//
// Two devices share a tunnel if *either* may reach the other. The
// closure is symmetric because WireGuard is: a tunnel only exists if
// both ends hold the other's public key, so a one-way grant would
// produce a tunnel that cannot carry traffic in any direction.
//
// This means the role model's directionality is not enforced at this
// layer — see CanShareTunnel. What it does enforce, cryptographically,
// is that device pairs with no grant in either direction have no tunnel
// and never learn each other's keys.
//
// Revoked devices are dropped entirely. The role policy is passed
// through unchanged: it names roles but contains no keys or endpoints,
// and a node needs it to interpret the roles of the peers it can see.
//
// If the device is not present in the network state, the result
// contains no devices at all.
func FilterFor(n Network, deviceName string) Network {
	out := Network{Policy: n.Policy, Revoked: n.Revoked, Successions: n.Successions}

	out.Quarantined = n.Quarantined
	for _, l := range n.Lost {
		l.Reports = nil // the owner fetches them; nobody else sees where it is
		out.Lost = append(out.Lost, l)
	}
	if self, ok := n.Device(deviceName); ok {
		for _, a := range n.Alerts {
			if a.sees(self.Owner) {
				a.Replies = nil
				out.Alerts = append(out.Alerts, a)
			}
		}
	}
	if self, ok := n.Device(deviceName); ok && self.Owner != "" {
		for _, oc := range n.OwnerCerts {
			if oc.Owner == self.Owner {
				out.OwnerCerts = append(out.OwnerCerts, oc)
			}
		}
	}
	self, ok := n.Device(deviceName)
	if !ok {
		return out
	}
	// A quarantined device learns it is quarantined and nothing else.
	if n.IsQuarantined(self.PublicKey) {
		out.Devices = []Device{self}
		return out
	}

	for _, d := range n.Devices {
		if n.IsCutOff(d.PublicKey) {
			continue
		}
		if d.Name == deviceName {
			out.Devices = append(out.Devices, d)
			continue
		}
		if CanShareTunnel(n.Policy, self, d) {
			out.Devices = append(out.Devices, d)
		}
	}
	return out
}

// CanShareTunnel reports whether two devices should hold a WireGuard
// tunnel to each other: true when either device's roles grant reaching
// the other.
//
// Callers wanting to know whether a *connection* is permitted (as
// opposed to whether a tunnel exists) must additionally check direction
// via Policy.Resolve(src.Roles).CanReachDevice(dst.Roles). Enforcing
// that distinction on live traffic needs a packet filter on the mesh
// interface, which is not implemented yet.
func CanShareTunnel(p roles.Policy, a, b Device) bool {
	if p.Resolve(a.Roles).CanReachDevice(b.Roles) {
		return true
	}
	if p.Resolve(b.Roles).CanReachDevice(a.Roles) {
		return true
	}
	// An owner's devices are one group: they always reach each other
	// (whatever their roles), to share what they know and be each other's
	// way out.
	if a.Owner != "" && a.Owner == b.Owner && a.Network == b.Network {
		return true
	}
	// Onion routing: every device reaches the network's relays, and the
	// relays each other. Their packet filters still admit nothing but
	// the onion port (agent.OnionPort, an open service port).
	if p.Profile.Features().Onion && a.Network == b.Network && (a.OnionKey != "" || b.OnionKey != "") {
		return true
	}
	// Using a share needs a tunnel to its gateway. That doesn't open the
	// gateway itself: its packet filter still decides who may connect to
	// its own services, and its share rules what gets forwarded.
	return usesShareVia(p, a, b) || usesShareVia(p, b, a)
}

func usesShareVia(p roles.Policy, user, gateway Device) bool {
	for _, s := range p.Netshares {
		if s.Via == gateway.Name && s.Via != user.Name && p.ShareUsable(s, user.Member(), gateway.Owner) {
			return true
		}
	}
	// A grant to run jobs or keep cloud pieces on the gateway needs a
	// tunnel to it too.
	now := time.Now()
	for _, g := range p.Grants {
		if (g.Share == roles.ComputeShare || g.Share == roles.StorageShare || g.Share == roles.ContainersShare || g.Share == roles.WayShare) && g.IssuedBy == gateway.Name && g.Valid(user.Member(), now) {
			return true
		}
	}
	return false
}

// Member is the device as share rules see it.
func (d Device) Member() roles.Member {
	return roles.Member{Name: d.Name, Roles: d.Roles, Owner: d.Owner, Network: d.Network}
}

// OwnerOf is the named device's owner ("" if unknown).
func (n Network) OwnerOf(name string) string {
	if d, ok := n.Device(name); ok {
		return d.Owner
	}
	return ""
}
