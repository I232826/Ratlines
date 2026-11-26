package mesh

import (
	"encoding/binary"
	"net/netip"
)

// NetMap gives a network its own local address range on this device, so
// several networks using the same addresses inside (10.44.x.y) stay apart
// here: network B's device 10.44.0.5 is 10.101.0.5 on this device,
// network C's 10.102.0.5. It swaps the prefix at the tunnel's edge,
// statelessly, both ways, and fixes the checksums (IPv4 header, TCP, UDP).
type NetMap struct {
	Net, Local netip.Prefix // same length, IPv4
	// Host and Self: where the OS sends from one address for every network
	// (Android gives a VPN one), this device's address there (Host) is its
	// address in this network (Self), both ways.
	Host, Self netip.Addr
}

// Valid reports whether the map can be used.
func (m NetMap) Valid() bool {
	return m.Net.IsValid() && m.Local.IsValid() && m.Net.Bits() == m.Local.Bits() && m.Net.Addr().Is4() && m.Local.Addr().Is4() && m.Net.Masked() != m.Local.Masked()
}

// ToNet maps an address in Local to Net (others unchanged).
func (m NetMap) ToNet(a netip.Addr) netip.Addr { return swap(a, m.Local, m.Net) }

// ToLocal maps an address in Net to Local (others unchanged).
func (m NetMap) ToLocal(a netip.Addr) netip.Addr { return swap(a, m.Net, m.Local) }

func swap(a netip.Addr, from, to netip.Prefix) netip.Addr {
	if !a.Is4() || !from.Contains(a) {
		return a
	}
	b, t := a.As4(), to.Masked().Addr().As4()
	bits := from.Bits()
	var out [4]byte
	for i := 0; i < 4; i++ {
		keep := byte(0xff)
		switch {
		case bits >= 8*(i+1):
			keep = 0
		case bits > 8*i:
			keep = byte(0xff) >> (bits - 8*i)
		}
		out[i] = (t[i] &^ keep) | (b[i] & keep)
	}
	return netip.AddrFrom4(out)
}

// Outbound rewrites a packet this device sends into the network: Local
// addresses become Net ones.
func (m NetMap) Outbound(p []byte) { m.rewrite(p, m.Local, m.Net, m.Host, m.Self, true) }

// Inbound rewrites a packet the network delivers here: Net addresses
// become Local ones.
func (m NetMap) Inbound(p []byte) { m.rewrite(p, m.Net, m.Local, m.Self, m.Host, false) }

// rewrite maps the prefix (from → to) in both addresses; and this
// device's own address (own → as), in the source going out, in the
// destination coming in.
func (m NetMap) rewrite(p []byte, from, to netip.Prefix, own, as netip.Addr, out bool) {
	if len(p) < 20 || p[0]>>4 != 4 {
		return
	}
	ihl := int(p[0]&0x0f) * 4
	if ihl < 20 || len(p) < ihl {
		return
	}
	oldSrc, oldDst := [4]byte(p[12:16]), [4]byte(p[16:20])
	src := swap(netip.AddrFrom4(oldSrc), from, to).As4()
	dst := swap(netip.AddrFrom4(oldDst), from, to).As4()
	if own.IsValid() && as.IsValid() {
		if out && netip.AddrFrom4(oldSrc) == own {
			src = as.As4()
		}
		if !out && netip.AddrFrom4(oldDst) == own {
			dst = as.As4()
		}
	}
	if src == oldSrc && dst == oldDst {
		return
	}
	copy(p[12:16], src[:])
	copy(p[16:20], dst[:])
	// IPv4 header checksum.
	p[10], p[11] = 0, 0
	binary.BigEndian.PutUint16(p[10:12], checksum(p[:ihl], 0))
	// TCP/UDP checksums cover the addresses (pseudo-header): adjust them
	// incrementally, in the first fragment only.
	if binary.BigEndian.Uint16(p[6:8])&0x1fff != 0 {
		return
	}
	var off int
	switch p[9] {
	case protoTCP:
		off = ihl + 16
	case protoUDP:
		off = ihl + 6
	default:
		return
	}
	if len(p) < off+2 {
		return
	}
	old := binary.BigEndian.Uint16(p[off : off+2])
	if p[9] == protoUDP && old == 0 {
		return // no checksum
	}
	sum := ^old
	sum = csumReplace(sum, oldSrc[:], src[:])
	sum = csumReplace(sum, oldDst[:], dst[:])
	nv := ^sum
	if p[9] == protoUDP && nv == 0 {
		nv = 0xffff
	}
	binary.BigEndian.PutUint16(p[off:off+2], nv)
}

// csumReplace updates a (complemented) one's-complement sum for 4 bytes
// replaced (RFC 1624).
func csumReplace(sum uint16, old, new []byte) uint16 {
	s := uint32(sum)
	for i := 0; i < len(old); i += 2 {
		s += uint32(^binary.BigEndian.Uint16(old[i:])) & 0xffff
		s += uint32(binary.BigEndian.Uint16(new[i:]))
	}
	for s>>16 != 0 {
		s = s&0xffff + s>>16
	}
	return uint16(s)
}

func checksum(b []byte, init uint32) uint16 {
	s := init
	for i := 0; i+1 < len(b); i += 2 {
		s += uint32(binary.BigEndian.Uint16(b[i:]))
	}
	if len(b)%2 == 1 {
		s += uint32(b[len(b)-1]) << 8
	}
	for s>>16 != 0 {
		s = s&0xffff + s>>16
	}
	return ^uint16(s)
}
