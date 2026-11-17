package coord

import (
	"fmt"
	"net/netip"
	"slices"
)

// Register implements enroll.Registrar: it adds an enrolled device, or
// re-keys one the same identity enrolled before (revoking the old key),
// and returns the device's mesh IP. The change is saved at once.
func (s *Server) Register(name, wgKey string, roles []string, enrolledBy, meshCIDR string) (string, error) {
	prefix, err := netip.ParsePrefix(meshCIDR)
	if err != nil || !prefix.Addr().Is4() {
		return "", fmt.Errorf("mesh_cidr %q must be an IPv4 prefix", meshCIDR)
	}
	prefix = prefix.Masked()

	s.mu.Lock()
	for _, r := range roles {
		if _, ok := s.net.Policy.Lookup(r); !ok {
			s.mu.Unlock()
			return "", fmt.Errorf("role %q isn't defined in this network's policy", r)
		}
	}
	for _, d := range s.net.Devices {
		if d.PublicKey == wgKey && d.Name != name {
			s.mu.Unlock()
			return "", fmt.Errorf("that WireGuard key is already enrolled as %q", d.Name)
		}
	}
	var ip string
	for i, d := range s.net.Devices {
		if d.Name != name {
			continue
		}
		if d.EnrolledBy == "" || d.EnrolledBy != enrolledBy {
			s.mu.Unlock()
			return "", fmt.Errorf("the name %q is taken by another device; pick another name", name)
		}
		// Re-enrollment by the same identity: new keys, old key revoked.
		if d.PublicKey != wgKey && !s.net.IsRevoked(d.PublicKey) {
			s.net.Revoked = append(s.net.Revoked, d.PublicKey)
		}
		s.net.Devices[i].PublicKey = wgKey
		s.net.Devices[i].Roles = roles
		ip = d.MeshIP
	}
	if ip == "" {
		ip, err = s.freeIPLocked(prefix)
		if err != nil {
			s.mu.Unlock()
			return "", err
		}
		s.net.Devices = append(s.net.Devices, Device{Name: name, PublicKey: wgKey, MeshIP: ip, Roles: slices.Clone(roles), EnrolledBy: enrolledBy})
	}
	s.mu.Unlock()
	s.persist()
	s.broadcast(Event{Type: "device_add", Data: map[string]string{"name": name}})
	return ip, nil
}

// freeIPLocked returns the lowest host address in prefix that no device
// uses. Caller holds the write lock.
func (s *Server) freeIPLocked(prefix netip.Prefix) (string, error) {
	used := map[netip.Addr]bool{}
	for _, d := range s.net.Devices {
		if a, err := netip.ParseAddr(d.MeshIP); err == nil {
			used[a] = true
		}
	}
	last := lastAddr(prefix)
	for a := prefix.Addr().Next(); a.IsValid() && prefix.Contains(a) && a != last; a = a.Next() {
		if !used[a] {
			return a.String(), nil
		}
	}
	return "", fmt.Errorf("no free mesh address left in %s", prefix)
}

func lastAddr(p netip.Prefix) netip.Addr {
	b := p.Addr().As4()
	host := 32 - p.Bits()
	v := uint32(b[0])<<24 | uint32(b[1])<<16 | uint32(b[2])<<8 | uint32(b[3])
	v |= (1 << host) - 1
	return netip.AddrFrom4([4]byte{byte(v >> 24), byte(v >> 16), byte(v >> 8), byte(v)})
}
