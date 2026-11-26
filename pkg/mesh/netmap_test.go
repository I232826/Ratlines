package mesh

import (
	"encoding/binary"
	"net/netip"
	"testing"
)

func tcpPacket(src, dst string) []byte {
	p := make([]byte, 40)
	p[0], p[9] = 0x45, protoTCP
	binary.BigEndian.PutUint16(p[2:4], 40)
	s, d := netip.MustParseAddr(src).As4(), netip.MustParseAddr(dst).As4()
	copy(p[12:16], s[:])
	copy(p[16:20], d[:])
	binary.BigEndian.PutUint16(p[20:], 40000)
	binary.BigEndian.PutUint16(p[22:], 22)
	p[32] = 0x50
	binary.BigEndian.PutUint16(p[10:12], checksum(p[:20], 0))
	binary.BigEndian.PutUint16(p[36:38], tcpSum(p))
	return p
}

// tcpSum computes the TCP checksum from scratch (pseudo-header + segment).
func tcpSum(p []byte) uint16 {
	seg := append([]byte(nil), p[20:]...)
	seg[16], seg[17] = 0, 0
	var ph []byte
	ph = append(ph, p[12:20]...)
	ph = append(ph, 0, protoTCP, 0, byte(len(seg)))
	return checksum(append(ph, seg...), 0)
}

func TestNetMap(t *testing.T) {
	m := NetMap{Net: netip.MustParsePrefix("10.44.0.0/16"), Local: netip.MustParsePrefix("10.101.0.0/16")}
	if !m.Valid() {
		t.Fatal("invalid")
	}
	if got := m.ToLocal(netip.MustParseAddr("10.44.3.7")); got.String() != "10.101.3.7" {
		t.Fatal(got)
	}
	if got := m.ToNet(netip.MustParseAddr("192.168.1.1")); got.String() != "192.168.1.1" {
		t.Fatal("outside the range changed")
	}
	// Outbound: from this device's local address to a local peer address.
	p := tcpPacket("10.101.0.10", "10.101.0.5")
	m.Outbound(p)
	if netip.AddrFrom4([4]byte(p[12:16])).String() != "10.44.0.10" || netip.AddrFrom4([4]byte(p[16:20])).String() != "10.44.0.5" {
		t.Fatal("not rewritten")
	}
	if checksum(p[:20], 0) != 0 {
		t.Fatal("IP checksum wrong")
	}
	if got, want := binary.BigEndian.Uint16(p[36:38]), tcpSum(p); got != want {
		t.Fatalf("TCP checksum %x, want %x", got, want)
	}
	m.Inbound(p)
	if netip.AddrFrom4([4]byte(p[12:16])).String() != "10.101.0.10" || binary.BigEndian.Uint16(p[36:38]) != tcpSum(p) {
		t.Fatal("not back")
	}
	// Internet traffic (an exit) keeps its outside address.
	q := tcpPacket("10.101.0.10", "1.1.1.1")
	m.Outbound(q)
	if netip.AddrFrom4([4]byte(q[16:20])).String() != "1.1.1.1" || binary.BigEndian.Uint16(q[36:38]) != tcpSum(q) {
		t.Fatal("exit traffic broken")
	}
}
