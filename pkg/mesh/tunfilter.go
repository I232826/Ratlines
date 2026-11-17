package mesh

import (
	"encoding/binary"
	"net"
	"net/netip"
	"sync"
	"time"
)

// TUNFilter enforces role directionality in userspace, for platforms
// where the agent can't use iptables (Android apps). It sees every
// packet between WireGuard and the TUN device: packets this device sends
// open "flows"; packets coming in from the mesh are let through if their
// source may reach this device (the allowed set), or if they answer a
// flow this device opened (TCP/UDP by address and ports, ICMP echo by
// identifier). Everything else is dropped.
//
// Like the iptables filter, it lets everything through until the first
// Apply.
type TUNFilter struct {
	mu      sync.Mutex
	applied bool
	allowed map[netip.Addr]bool
	flows   map[flowKey]time.Time
	now     func() time.Time
}

// flowTTL is how long a flow stays open without outgoing packets.
const flowTTL = 10 * time.Minute

type flowKey struct {
	proto      uint8
	remote     netip.Addr
	remotePort uint16 // TCP/UDP; ICMP: the echo identifier
	localPort  uint16
}

// NewTUNFilter returns a filter that allows everything until Apply.
func NewTUNFilter() *TUNFilter {
	return &TUNFilter{flows: map[flowKey]time.Time{}, now: time.Now}
}

// Apply sets which mesh sources may start connections to this device.
func (f *TUNFilter) Apply(allowed []net.IP) error {
	m := make(map[netip.Addr]bool, len(allowed))
	for _, ip := range allowed {
		if a, ok := netip.AddrFromSlice(ip); ok {
			m[a.Unmap()] = true
		}
	}
	f.mu.Lock()
	f.allowed, f.applied = m, true
	f.mu.Unlock()
	return nil
}

// Delete lets everything through again.
func (f *TUNFilter) Delete() error {
	f.mu.Lock()
	f.applied = false
	f.mu.Unlock()
	return nil
}

const (
	protoICMP   = 1
	protoTCP    = 6
	protoUDP    = 17
	protoICMPv6 = 58
)

// parsed is what the filter needs from an IP packet.
type parsed struct {
	proto            uint8
	src, dst         netip.Addr
	srcPort, dstPort uint16
	tcpFlags         uint8
	icmpType         uint8
	ok               bool
}

func parse(pkt []byte) parsed {
	var p parsed
	if len(pkt) < 1 {
		return p
	}
	var l4 []byte
	switch pkt[0] >> 4 {
	case 4:
		if len(pkt) < 20 {
			return p
		}
		ihl := int(pkt[0]&0x0f) * 4
		if ihl < 20 || len(pkt) < ihl {
			return p
		}
		p.proto = pkt[9]
		p.src, _ = netip.AddrFromSlice(pkt[12:16])
		p.dst, _ = netip.AddrFromSlice(pkt[16:20])
		// Only the first fragment has the ports.
		if binary.BigEndian.Uint16(pkt[6:8])&0x1fff != 0 {
			p.ok = true
			return p
		}
		l4 = pkt[ihl:]
	case 6:
		if len(pkt) < 40 {
			return p
		}
		p.proto = pkt[6] // extension headers aren't followed: treated as "other"
		p.src, _ = netip.AddrFromSlice(pkt[8:24])
		p.dst, _ = netip.AddrFromSlice(pkt[24:40])
		l4 = pkt[40:]
	default:
		return p
	}
	switch p.proto {
	case protoTCP:
		if len(l4) >= 14 {
			p.srcPort, p.dstPort = binary.BigEndian.Uint16(l4), binary.BigEndian.Uint16(l4[2:])
			p.tcpFlags = l4[13]
		}
	case protoUDP:
		if len(l4) >= 4 {
			p.srcPort, p.dstPort = binary.BigEndian.Uint16(l4), binary.BigEndian.Uint16(l4[2:])
		}
	case protoICMP, protoICMPv6:
		if len(l4) >= 6 {
			p.icmpType = l4[0]
			p.srcPort = binary.BigEndian.Uint16(l4[4:]) // echo identifier
			p.dstPort = p.srcPort
		}
	}
	p.ok = true
	return p
}

// Outbound records a packet this device sends into the mesh.
func (f *TUNFilter) Outbound(pkt []byte) {
	p := parse(pkt)
	if !p.ok {
		return
	}
	k := flowKey{proto: p.proto, remote: p.dst, remotePort: p.dstPort, localPort: p.srcPort}
	if p.proto == protoICMP || p.proto == protoICMPv6 {
		k.localPort = 0
	}
	now := f.now()
	f.mu.Lock()
	f.flows[k] = now
	if len(f.flows) > 8192 {
		for fk, t := range f.flows {
			if now.Sub(t) > flowTTL {
				delete(f.flows, fk)
			}
		}
	}
	f.mu.Unlock()
}

// Inbound reports whether a packet arriving from the mesh may be
// delivered to this device.
func (f *TUNFilter) Inbound(pkt []byte) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	if !f.applied {
		return true
	}
	p := parse(pkt)
	if !p.ok {
		return false
	}
	if f.allowed[p.src] {
		return true
	}
	k := flowKey{proto: p.proto, remote: p.src, remotePort: p.srcPort, localPort: p.dstPort}
	if p.proto == protoICMP || p.proto == protoICMPv6 {
		// Only echo replies (and errors about our own packets would need
		// more parsing; they're dropped) answer our pings.
		if p.icmpType != 0 && p.icmpType != 129 {
			return false
		}
		k.localPort = 0
	}
	t, ok := f.flows[k]
	return ok && f.now().Sub(t) <= flowTTL
}
