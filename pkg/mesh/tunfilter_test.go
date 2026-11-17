package mesh

import (
	"encoding/binary"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

// ipv4 builds a minimal IPv4 packet with a TCP/UDP/ICMP header.
func ipv4(proto uint8, src, dst string, sport, dport uint16, tcpFlags uint8) []byte {
	p := make([]byte, 20+20)
	p[0] = 0x45
	p[9] = proto
	copy(p[12:16], net.ParseIP(src).To4())
	copy(p[16:20], net.ParseIP(dst).To4())
	l4 := p[20:]
	switch proto {
	case protoTCP:
		binary.BigEndian.PutUint16(l4, sport)
		binary.BigEndian.PutUint16(l4[2:], dport)
		l4[13] = tcpFlags
	case protoUDP:
		binary.BigEndian.PutUint16(l4, sport)
		binary.BigEndian.PutUint16(l4[2:], dport)
	case protoICMP:
		l4[0] = uint8(tcpFlags) // reuse as the ICMP type
		binary.BigEndian.PutUint16(l4[4:], sport)
	}
	return p
}

const (
	syn    = 0x02
	synAck = 0x12
	ack    = 0x10
	me     = "10.44.0.3"
	server = "10.44.0.1"
	guest  = "10.44.0.9"
)

func TestTUNFilter(t *testing.T) {
	f := NewTUNFilter()
	if !f.Inbound(ipv4(protoTCP, guest, me, 4000, 22, syn)) {
		t.Fatal("before Apply, everything is let through (like the iptables filter)")
	}
	f.Apply([]net.IP{net.ParseIP(server)})

	cases := []struct {
		name string
		pkt  []byte
		want bool
	}{
		{"allowed source starts a connection", ipv4(protoTCP, server, me, 5000, 22, syn), true},
		{"other source can't", ipv4(protoTCP, guest, me, 4000, 22, syn), false},
		{"or sneak in a non-SYN", ipv4(protoTCP, guest, me, 4000, 22, ack), false},
		{"or UDP", ipv4(protoUDP, guest, me, 53, 5353, 0), false},
		{"or ping", ipv4(protoICMP, guest, me, 7, 7, 8), false},
		{"garbage", []byte{0x45, 0, 1}, false},
	}
	for _, c := range cases {
		if got := f.Inbound(c.pkt); got != c.want {
			t.Errorf("%s: got %v", c.name, got)
		}
	}

	// This device opens connections to the guest: replies get in.
	f.Outbound(ipv4(protoTCP, me, guest, 41000, 80, syn))
	f.Outbound(ipv4(protoUDP, me, guest, 41001, 53, 0))
	f.Outbound(ipv4(protoICMP, me, guest, 77, 77, 8))
	replies := []struct {
		name string
		pkt  []byte
		want bool
	}{
		{"TCP reply", ipv4(protoTCP, guest, me, 80, 41000, synAck), true},
		{"UDP reply", ipv4(protoUDP, guest, me, 53, 41001, 0), true},
		{"echo reply", ipv4(protoICMP, guest, me, 77, 77, 0), true},
		{"echo request with our identifier isn't a reply", ipv4(protoICMP, guest, me, 77, 77, 8), false},
		{"other port", ipv4(protoTCP, guest, me, 81, 41000, synAck), false},
		{"other local port", ipv4(protoUDP, guest, me, 53, 41002, 0), false},
	}
	for _, c := range replies {
		if got := f.Inbound(c.pkt); got != c.want {
			t.Errorf("%s: got %v", c.name, got)
		}
	}

	// Flows expire.
	later := time.Now().Add(flowTTL + time.Minute)
	f.now = func() time.Time { return later }
	if f.Inbound(ipv4(protoTCP, guest, me, 80, 41000, ack)) {
		t.Error("expired flow still open")
	}
	f.Delete()
	if !f.Inbound(ipv4(protoTCP, guest, me, 4000, 22, syn)) {
		t.Error("Delete didn't open the filter")
	}
}

func TestUAPISetAndParse(t *testing.T) {
	k, _ := wgtypes.GeneratePrivateKey()
	p1, _ := wgtypes.GeneratePrivateKey()
	p2, _ := wgtypes.GeneratePrivateKey()
	port := 51820
	ka := 25 * time.Second
	_, ipn, _ := net.ParseCIDR("10.44.0.2/32")
	set := uapiSet(wgtypes.Config{PrivateKey: &k, ListenPort: &port, ReplacePeers: true, Peers: []wgtypes.PeerConfig{
		{PublicKey: p1.PublicKey(), Endpoint: &net.UDPAddr{IP: net.IPv4(192, 0, 2, 1), Port: 4000}, PersistentKeepaliveInterval: &ka, ReplaceAllowedIPs: true, AllowedIPs: []net.IPNet{*ipn}},
		{PublicKey: p2.PublicKey(), Remove: true},
	}})
	for _, want := range []string{"listen_port=51820\n", "replace_peers=true\n", "endpoint=192.0.2.1:4000\n", "persistent_keepalive_interval=25\n", "allowed_ip=10.44.0.2/32\n", "remove=true\n"} {
		if !strings.Contains(set, want) {
			t.Errorf("set lacks %q:\n%s", want, set)
		}
	}
	if strings.Index(set, "remove=true") < strings.LastIndex(set, "public_key=") {
		t.Error("remove belongs to the second peer")
	}

	get := "private_key=00\nlisten_port=51820\npublic_key=" + hexKey(p1.PublicKey()) +
		"\nendpoint=192.0.2.1:4000\nlast_handshake_time_sec=1700000000\nlast_handshake_time_nsec=5\nrx_bytes=10\ntx_bytes=20\npersistent_keepalive_interval=25\nallowed_ip=10.44.0.2/32\nprotocol_version=1\n" +
		"public_key=" + hexKey(p2.PublicKey()) + "\nendpoint=[2001:db8::1]:51820\nlast_handshake_time_sec=0\nlast_handshake_time_nsec=0\n"
	peers, err := uapiPeers(get)
	if err != nil || len(peers) != 2 {
		t.Fatalf("%v %v", peers, err)
	}
	if peers[0].LastHandshakeTime.Unix() != 1700000000 || peers[0].ReceiveBytes != 10 || peers[0].TransmitBytes != 20 || peers[0].Endpoint.String() != "192.0.2.1:4000" || peers[0].AllowedIPs[0].String() != "10.44.0.2/32" {
		t.Errorf("peer 0: %+v", peers[0])
	}
	if !peers[1].LastHandshakeTime.IsZero() || netip.MustParseAddrPort(peers[1].Endpoint.String()).Port() != 51820 {
		t.Errorf("peer 1: %+v", peers[1])
	}
}

func hexKey(k wgtypes.Key) string {
	const digits = "0123456789abcdef"
	out := make([]byte, 64)
	for i, b := range k {
		out[2*i], out[2*i+1] = digits[b>>4], digits[b&0xf]
	}
	return string(out)
}
