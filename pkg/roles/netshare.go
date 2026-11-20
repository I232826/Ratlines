package roles

import (
	"fmt"
	"hash/fnv"
	"net/netip"
	"slices"
	"strconv"
	"strings"
)

// Netshare is something a device shares through Ratlines that isn't
// itself a Ratlines device: a media server or NAS on its LAN (host, port),
// a whole network (subnet), or its internet connection (exit). See
// SHARING.md.
//
// Shares are split-tunnel: a device using a share routes only that share's
// address into the mesh; everything else stays on its own connection. Any
// number of shares, through any number of gateways, work side by side.
type Netshare struct {
	Name string `json:"name"`
	// OfferedBy is set when the machine's owner offered the share from the
	// machine itself (grant.go), rather than an admin defining it.
	OfferedBy string `json:"offered_by,omitempty"`
	// Via is the gateway: the device that reaches the target and forwards
	// to it. It must run Linux (Android can't forward).
	Via string `json:"via"`
	// Kind is KindHost, KindPort, KindSubnet or KindExit.
	Kind string `json:"kind"`
	// Target is what's shared, as the gateway sees it: an IP (host, port)
	// or a CIDR (subnet). Unused for exit.
	Target string `json:"target,omitempty"`
	// Ports, for KindPort: "8096", "445/tcp", "5000-5010/udp" (no protocol
	// means tcp and udp).
	Ports []string `json:"ports,omitempty"`
	// Address is where users reach a host/port share: an IP in ShareNet.
	// Left empty, one is derived from the name, so every node agrees on it
	// without coordination. A subnet share is reached at its own CIDR.
	Address string `json:"address,omitempty"`
	// For lists the roles that may use the share; "*" is everyone.
	For []string `json:"for"`
}

// Netshare kinds.
const (
	ShareHost   = "host"
	SharePort   = "port"
	ShareSubnet = "subnet"
	ShareExit   = "exit"
)

// ShareNet is the address space host/port shares are reached at.
var ShareNet = netip.MustParsePrefix("10.45.0.0/16")

// ShareAddress is where users reach a host/port share.
func (s Netshare) ShareAddress() netip.Addr {
	if a, err := netip.ParseAddr(s.Address); err == nil {
		return a
	}
	h := fnv.New32a()
	h.Write([]byte(s.Name))
	v := h.Sum32() % (1<<16 - 2)
	v++ // never .0.0
	if v&0xff == 0 || v&0xff == 0xff {
		v ^= 1
	}
	b := ShareNet.Addr().As4()
	return netip.AddrFrom4([4]byte{b[0], b[1], byte(v >> 8), byte(v)})
}

// Prefix is what a user routes into the mesh for this share.
func (s Netshare) Prefix() netip.Prefix {
	switch s.Kind {
	case ShareHost, SharePort:
		return netip.PrefixFrom(s.ShareAddress(), 32)
	case ShareSubnet:
		p, _ := netip.ParsePrefix(s.Target)
		return p.Masked()
	case ShareExit:
		return netip.MustParsePrefix("0.0.0.0/0")
	}
	return netip.Prefix{}
}

// TargetAddr is the shared host (host, port kinds).
func (s Netshare) TargetAddr() netip.Addr {
	a, _ := netip.ParseAddr(s.Target)
	return a
}

// PortRange is one entry of Ports.
type PortRange struct {
	Proto    string // "tcp", "udp", or "" for both
	From, To uint16
}

// PortRanges parses Ports.
func (s Netshare) PortRanges() ([]PortRange, error) {
	var out []PortRange
	for _, p := range s.Ports {
		spec, proto, _ := strings.Cut(strings.TrimSpace(p), "/")
		if proto != "" && proto != "tcp" && proto != "udp" {
			return nil, fmt.Errorf("port %q: protocol must be tcp or udp", p)
		}
		lo, hi, isRange := strings.Cut(spec, "-")
		a, err := strconv.ParseUint(lo, 10, 16)
		if err != nil || a == 0 {
			return nil, fmt.Errorf("port %q", p)
		}
		b := a
		if isRange {
			if b, err = strconv.ParseUint(hi, 10, 16); err != nil || b < a {
				return nil, fmt.Errorf("port range %q", p)
			}
		}
		out = append(out, PortRange{Proto: proto, From: uint16(a), To: uint16(b)})
	}
	return out, nil
}

// SameOwner in a share's For: usable by devices with the same owner as
// the gateway — "my server gets internet through my own PC", never anyone
// else's.
const SameOwner = "@same-owner"

// Member is a device as share rules see it.
type Member struct {
	Name  string
	Roles []string
	Owner string
	// Network is the member's network when federated ("network:<name>"
	// in a grant's To matches it).
	Network string
}

// UsableBy reports whether device m may use the share, whose gateway
// belongs to gatewayOwner.
func (s Netshare) UsableBy(m Member, gatewayOwner string) bool {
	if slices.Contains(s.For, Wildcard) {
		return true
	}
	if slices.Contains(s.For, SameOwner) && m.Owner != "" && m.Owner == gatewayOwner {
		return true
	}
	for _, r := range m.Roles {
		if slices.Contains(s.For, r) {
			return true
		}
	}
	return false
}

// SharesFor lists the shares device m may use, not counting ones it is
// the gateway for. ownerOf gives a gateway device's owner.
func (p Policy) SharesFor(m Member, ownerOf func(device string) string) []Netshare {
	var out []Netshare
	for _, s := range p.Netshares {
		if s.Via != m.Name && p.ShareUsable(s, m, ownerOf(s.Via)) {
			out = append(out, s)
		}
	}
	return out
}

// SharesVia lists the shares a device is the gateway for.
func (p Policy) SharesVia(device string) []Netshare {
	var out []Netshare
	for _, s := range p.Netshares {
		if s.Via == device {
			out = append(out, s)
		}
	}
	return out
}

func (p Policy) validateNetshares() error {
	names := map[string]bool{}
	addrs := map[netip.Addr]string{}
	var subnets []Netshare
	for _, s := range p.Netshares {
		if s.Name == "" || s.Via == "" {
			return fmt.Errorf("roles: netshare needs a name and a via (gateway device)")
		}
		if names[s.Name] {
			return fmt.Errorf("roles: duplicate netshare %q", s.Name)
		}
		names[s.Name] = true
		if _, exclusive := p.ResourceOfShare(s.Name); len(s.For) == 0 && !exclusive && s.OfferedBy == "" {
			return fmt.Errorf("roles: netshare %q: \"for\" (who may use it) is empty", s.Name)
		}
		for _, r := range s.For {
			if _, ok := p.Lookup(r); !ok && r != Wildcard && r != SameOwner {
				return fmt.Errorf("roles: netshare %q: unknown role %q", s.Name, r)
			}
		}
		switch s.Kind {
		case ShareHost, SharePort:
			if !s.TargetAddr().Is4() {
				return fmt.Errorf("roles: netshare %q: target must be an IPv4 address", s.Name)
			}
			a := s.ShareAddress()
			if !ShareNet.Contains(a) {
				return fmt.Errorf("roles: netshare %q: address %s is outside %s", s.Name, a, ShareNet)
			}
			if other, dup := addrs[a]; dup {
				return fmt.Errorf("roles: netshares %q and %q both get address %s; set \"address\" on one", other, s.Name, a)
			}
			addrs[a] = s.Name
			if s.Kind == SharePort {
				pr, err := s.PortRanges()
				if err != nil {
					return fmt.Errorf("roles: netshare %q: %v", s.Name, err)
				}
				if len(pr) == 0 {
					return fmt.Errorf("roles: netshare %q: a port share needs ports", s.Name)
				}
			} else if len(s.Ports) > 0 {
				return fmt.Errorf("roles: netshare %q: ports only go with kind \"port\"", s.Name)
			}
		case ShareSubnet:
			pf, err := netip.ParsePrefix(s.Target)
			if err != nil || !pf.Addr().Is4() {
				return fmt.Errorf("roles: netshare %q: target must be an IPv4 CIDR", s.Name)
			}
			if pf.Overlaps(ShareNet) || pf.Overlaps(netip.MustParsePrefix("10.44.0.0/16")) {
				return fmt.Errorf("roles: netshare %q: %s overlaps the mesh's own addresses", s.Name, pf)
			}
			for _, o := range subnets {
				if op, _ := netip.ParsePrefix(o.Target); op.Overlaps(pf) {
					return fmt.Errorf("roles: netshares %q and %q overlap; one device can't route both", o.Name, s.Name)
				}
			}
			subnets = append(subnets, s)
		case ShareExit:
			if s.Target != "" || len(s.Ports) > 0 {
				return fmt.Errorf("roles: netshare %q: an exit has no target or ports", s.Name)
			}
		default:
			return fmt.Errorf("roles: netshare %q: kind must be host, port, subnet or exit", s.Name)
		}
	}
	return nil
}

// Handout is a plain WireGuard config handed to a device that doesn't run
// Ratlines (a TV, a friend's laptop, a phone with just the WireGuard
// app). It reaches exactly one share, through that share's gateway, and
// nothing else. Only its public key is kept; the private key is given out
// once, in the config.
type Handout struct {
	Name      string `json:"name"`
	Share     string `json:"share"`
	PublicKey string `json:"public_key"`
	// Address is the client's address, in HandoutNet.
	Address string `json:"address"`
}

// HandoutNet is where handed-out clients get their addresses: inside the
// mesh range (so gateways treat them like mesh traffic), away from the
// devices' own addresses.
var HandoutNet = netip.MustParsePrefix("10.44.192.0/18")

// HandoutsVia lists the handouts whose share this device is the gateway for.
func (p Policy) HandoutsVia(device string) []Handout {
	via := map[string]bool{}
	for _, s := range p.SharesVia(device) {
		via[s.Name] = true
	}
	var out []Handout
	for _, h := range p.Handouts {
		if via[h.Share] {
			out = append(out, h)
		}
	}
	return out
}

// Share returns the named share.
func (p Policy) Share(name string) (Netshare, bool) {
	for _, s := range p.Netshares {
		if s.Name == name {
			return s, true
		}
	}
	return Netshare{}, false
}

// NextHandoutAddress is the first free address in HandoutNet.
func (p Policy) NextHandoutAddress() (netip.Addr, bool) {
	used := map[netip.Addr]bool{}
	for _, h := range p.Handouts {
		if a, err := netip.ParseAddr(h.Address); err == nil {
			used[a] = true
		}
	}
	for a := HandoutNet.Addr().Next(); HandoutNet.Contains(a); a = a.Next() {
		if b := a.As4(); b[3] == 0 || b[3] == 255 {
			continue
		}
		if !used[a] {
			return a, true
		}
	}
	return netip.Addr{}, false
}

func (p Policy) validateHandouts() error {
	names, addrs, keys := map[string]bool{}, map[string]bool{}, map[string]bool{}
	for _, h := range p.Handouts {
		if h.Name == "" || names[h.Name] {
			return fmt.Errorf("roles: handout needs a unique name (%q)", h.Name)
		}
		names[h.Name] = true
		if _, ok := p.Share(h.Share); !ok {
			return fmt.Errorf("roles: handout %q: no share %q", h.Name, h.Share)
		}
		a, err := netip.ParseAddr(h.Address)
		if err != nil || !HandoutNet.Contains(a) {
			return fmt.Errorf("roles: handout %q: address must be in %s", h.Name, HandoutNet)
		}
		if addrs[h.Address] || keys[h.PublicKey] {
			return fmt.Errorf("roles: handout %q: address or key used twice", h.Name)
		}
		addrs[h.Address], keys[h.PublicKey] = true, true
		if len(h.PublicKey) != 44 {
			return fmt.Errorf("roles: handout %q: bad public key", h.Name)
		}
	}
	return nil
}
