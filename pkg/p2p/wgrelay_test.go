package p2p

import (
	"context"
	"net"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"

	"github.com/I232826/Ratlines/pkg/relay"
	"github.com/I232826/Ratlines/pkg/roles"
)

func TestWireGuardOverLibp2p(t *testing.T) {
	if testing.Short() {
		t.Skip("spins up real libp2p hosts")
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	psk, _ := GeneratePSK()
	na := startNode(t, ctx, psk, nil)
	nb := startNode(t, ctx, psk, na.Addrs())
	waitFor(t, "hosts to connect", func() bool { return len(na.Peers()) > 0 && len(nb.Peers()) > 0 })

	o := newTestOwner(t)
	policy := roles.DefaultPolicy()
	privA, _ := wgtypes.GeneratePrivateKey()
	privB, _ := wgtypes.GeneratePrivateKey()
	ka, kb := privA.PublicKey(), privB.PublicKey()

	ga, err := NewGossip(ctx, na, rec("pc", ka.String(), "10.44.0.1", "desktop"), policy, o.gossipConfig(o.issueDevice(t, "pc", ka.String(), "desktop")), quietLogger())
	if err != nil {
		t.Fatal(err)
	}
	gb, err := NewGossip(ctx, nb, rec("phone", kb.String(), "10.44.0.2", "mobile"), policy, o.gossipConfig(o.issueDevice(t, "phone", kb.String(), "mobile")), quietLogger())
	if err != nil {
		t.Fatal(err)
	}
	defer ga.Close()
	defer gb.Close()
	waitFor(t, "records with libp2p addresses", func() bool {
		_, okA := ga.peerFor(kb)
		_, okB := gb.peerFor(ka)
		return okA && okB
	})

	wgA, _ := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	wgB, _ := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	defer wgA.Close()
	defer wgB.Close()
	fa := relay.NewForwarder(wgA.LocalAddr().(*net.UDPAddr).Port, ga.RelayTransport(), func(k wgtypes.Key) bool { return k == kb }, quietLogger())
	fb := relay.NewForwarder(wgB.LocalAddr().(*net.UDPAddr).Port, gb.RelayTransport(), func(k wgtypes.Key) bool { return k == ka }, quietLogger())
	defer fa.Close()
	defer fb.Close()

	ep, _ := fa.Endpoint(kb)
	wgA.WriteToUDP([]byte("wg handshake"), ep)
	wgB.SetReadDeadline(time.Now().Add(5 * time.Second))
	buf := make([]byte, 128)
	n, from, err := wgB.ReadFromUDP(buf)
	if err != nil || string(buf[:n]) != "wg handshake" {
		t.Fatalf("phone's WireGuard got %q, %v", buf[:n], err)
	}
	if !fb.IsRelayEndpoint(from) {
		t.Errorf("arrived from %v, not the forwarder's socket for pc", from)
	}

	wgB.WriteToUDP([]byte("wg reply"), from)
	wgA.SetReadDeadline(time.Now().Add(5 * time.Second))
	if n, _, err := wgA.ReadFromUDP(buf); err != nil || string(buf[:n]) != "wg reply" {
		t.Fatalf("reply: %q %v", buf[:n], err)
	}

	// A libp2p peer that isn't a known member can't use the relay.
	stranger := startNode(t, ctx, psk, na.Addrs())
	waitFor(t, "stranger connects", func() bool { return len(stranger.Peers()) > 0 })
	sctx, scancel := context.WithTimeout(ctx, 5*time.Second)
	defer scancel()
	s, err := stranger.Host().NewStream(sctx, na.ID(), wgDirect)
	if err == nil {
		relay.WriteFrame(s, ka, []byte("spoof"))
		s.SetReadDeadline(time.Now().Add(2 * time.Second))
		if _, err := s.Read(make([]byte, 1)); err == nil {
			t.Error("a stranger's relay stream wasn't reset")
		}
	}
	wgA.SetReadDeadline(time.Now().Add(time.Second))
	if n, _, err := wgA.ReadFromUDP(buf); err == nil {
		t.Errorf("a stranger's packet reached WireGuard: %q", buf[:n])
	}
}
