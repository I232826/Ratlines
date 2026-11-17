//go:build linux

package mesh

import (
	"encoding/binary"
	"net"
	"net/netip"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/tun/tuntest"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

func freePort(t *testing.T) int {
	t.Helper()
	c, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	return c.LocalAddr().(*net.UDPAddr).Port
}

type tunEnd struct {
	key  wgtypes.Key
	port int
	ip   net.IP
	ch   *tuntest.ChannelTUN
	dev  *TUNDevice
}

func newEnd(t *testing.T, ip string) *tunEnd {
	t.Helper()
	k, _ := wgtypes.GeneratePrivateKey()
	ch := tuntest.NewChannelTUN()
	d, err := NewTUNDevice(ch.TUN())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(d.Close)
	return &tunEnd{key: k, port: freePort(t), ip: net.ParseIP(ip).To4(), ch: ch, dev: d}
}

func (e *tunEnd) connect(t *testing.T, peers ...*tunEnd) {
	t.Helper()
	cfg := DeviceConfig{InterfaceName: "tun", PrivateKey: e.key, ListenPort: e.port}
	for _, p := range peers {
		cfg.Peers = append(cfg.Peers, Peer{
			PublicKey:  p.key.PublicKey(),
			Endpoint:   &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: p.port},
			AllowedIPs: []net.IPNet{{IP: p.ip, Mask: net.CIDRMask(32, 32)}},
		})
	}
	if err := e.dev.Configurator().Apply(cfg); err != nil {
		t.Fatal(err)
	}
}

func addr(ip net.IP) netip.Addr { a, _ := netip.AddrFromSlice(ip); return a }

// recv waits for a packet to come out of e's TUN (delivered from the mesh).
func recv(e *tunEnd, d time.Duration) []byte {
	select {
	case p := <-e.ch.Inbound:
		return p
	case <-time.After(d):
		return nil
	}
}

// TestTUNDevice: two in-process wireguard-go devices configured through
// UAPI, passing pings; the receiving side's filter decides who may start.
func TestTUNDevice(t *testing.T) {
	a, b := newEnd(t, "10.44.0.1"), newEnd(t, "10.44.0.2")
	a.connect(t, b)
	b.connect(t, a)

	// a pings b: delivered (no filter applied yet).
	a.ch.Outbound <- tuntest.Ping(addr(b.ip), addr(a.ip))
	if p := recv(b, 5*time.Second); p == nil {
		t.Fatal("ping didn't arrive")
	}
	peers, err := a.dev.Configurator().Peers("tun")
	if err != nil || len(peers) != 1 || peers[0].PublicKey != b.key.PublicKey() || peers[0].LastHandshakeTime.IsZero() || peers[0].TransmitBytes == 0 {
		t.Fatalf("peers read back: %+v, %v", peers, err)
	}
	if len(peers[0].AllowedIPs) != 1 || peers[0].AllowedIPs[0].String() != "10.44.0.2/32" {
		t.Fatalf("allowed IPs read back: %v", peers[0].AllowedIPs)
	}

	// b may not be reached by a: a's pings are dropped at b...
	b.dev.Filter().Apply(nil)
	a.ch.Outbound <- tuntest.Ping(addr(b.ip), addr(a.ip))
	if p := recv(b, time.Second); p != nil {
		t.Fatal("filtered ping got through")
	}
	// ...but b can still ping a and get the reply (a allows everyone).
	b.ch.Outbound <- tuntest.Ping(addr(a.ip), addr(b.ip))
	req := recv(a, 5*time.Second)
	if req == nil {
		t.Fatal("b's ping didn't reach a")
	}
	reply := echoReply(req)
	a.ch.Outbound <- reply
	if p := recv(b, 5*time.Second); p == nil {
		t.Fatal("the reply to b's own ping was dropped")
	}
	// Once a is allowed, it may start things too.
	b.dev.Filter().Apply([]net.IP{a.ip})
	a.ch.Outbound <- tuntest.Ping(addr(b.ip), addr(a.ip))
	if p := recv(b, 5*time.Second); p == nil {
		t.Fatal("allowed ping dropped")
	}

	// Removing the peer via Apply prunes it.
	a.connect(t)
	if peers, _ := a.dev.Configurator().Peers("tun"); len(peers) != 0 {
		t.Fatalf("peer not removed: %d left", len(peers))
	}
}

// echoReply turns an ICMPv4 echo request into its reply.
func echoReply(req []byte) []byte {
	r := append([]byte(nil), req...)
	copy(r[12:16], req[16:20])
	copy(r[16:20], req[12:16])
	ihl := int(r[0]&0x0f) * 4
	r[ihl] = 0 // echo reply
	r[ihl+2], r[ihl+3] = 0, 0
	var sum uint32
	for i := ihl; i+1 < len(r); i += 2 {
		sum += uint32(binary.BigEndian.Uint16(r[i:]))
	}
	for sum > 0xffff {
		sum = sum>>16 + sum&0xffff
	}
	binary.BigEndian.PutUint16(r[ihl+2:], ^uint16(sum))
	return r
}
