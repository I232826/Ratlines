package relay

import (
	"bytes"
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

func key(t *testing.T) wgtypes.Key {
	t.Helper()
	k, err := wgtypes.GeneratePrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	return k.PublicKey()
}

func TestFrameRoundTrip(t *testing.T) {
	k := key(t)
	var buf bytes.Buffer
	if err := WriteFrame(&buf, k, []byte("hello")); err != nil {
		t.Fatal(err)
	}
	gk, pkt, err := ReadFrame(&buf)
	if err != nil || gk != k || string(pkt) != "hello" {
		t.Fatalf("got %v %q %v", gk, pkt, err)
	}
	if err := WriteFrame(&buf, k, make([]byte, MaxPacket+1)); err == nil {
		t.Error("oversized packet accepted")
	}
}

// side is one host: a fake WireGuard socket plus its forwarder.
type side struct {
	key wgtypes.Key
	wg  *net.UDPConn
	fwd *Forwarder
}

func newSide(t *testing.T, ctx context.Context, srvURL string, k wgtypes.Key, peers ...wgtypes.Key) side {
	t.Helper()
	wg, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { wg.Close() })
	client := NewClient(ctx, func(ctx context.Context) (io.ReadWriteCloser, error) {
		return DialHTTP(ctx, srvURL+"/relay?key="+url.QueryEscape(k.String()), nil)
	}, nil)
	isPeer := func(p wgtypes.Key) bool {
		for _, x := range peers {
			if x == p {
				return true
			}
		}
		return false
	}
	fwd := NewForwarder(wg.LocalAddr().(*net.UDPAddr).Port, client, isPeer, nil)
	t.Cleanup(func() { fwd.Close() })
	deadline := time.Now().Add(5 * time.Second)
	for !client.Connected() && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
	}
	if !client.Connected() {
		t.Fatal("relay client never connected")
	}
	return side{k, wg, fwd}
}

func hubServer(t *testing.T, allow func(from, to wgtypes.Key) bool) *httptest.Server {
	hub := NewHub(allow, nil)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		k, err := wgtypes.ParseKey(r.URL.Query().Get("key"))
		if err != nil {
			http.Error(w, "bad key", 400)
			return
		}
		rw, err := Accept(w)
		if err != nil {
			return
		}
		hub.Serve(k, rw)
	}))
	t.Cleanup(srv.Close)
	return srv
}

// send has a's "WireGuard" send pkt to peer b through the relay, and
// returns what b's WireGuard receives and from which address.
func send(t *testing.T, a, b side, pkt string) (string, *net.UDPAddr) {
	t.Helper()
	ep, err := a.fwd.Endpoint(b.key)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := a.wg.WriteToUDP([]byte(pkt), ep); err != nil {
		t.Fatal(err)
	}
	b.wg.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 2048)
	n, from, err := b.wg.ReadFromUDP(buf)
	if err != nil {
		return "", nil
	}
	return string(buf[:n]), from
}

func TestRelayCarriesPacketsBothWays(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	srv := hubServer(t, func(from, to wgtypes.Key) bool { return true })
	ka, kb := key(t), key(t)
	a := newSide(t, ctx, srv.URL, ka, kb)
	b := newSide(t, ctx, srv.URL, kb, ka)

	got, from := send(t, a, b, "handshake-init")
	if got != "handshake-init" {
		t.Fatalf("b's WireGuard got %q", got)
	}
	// It must arrive from b's loopback socket *for a*, so b's WireGuard
	// roams a's endpoint there and replies go back through the relay.
	if want, _ := b.fwd.Endpoint(ka); from.Port != want.Port {
		t.Errorf("arrived from %v, want b's socket for a %v", from, want)
	}
	if !b.fwd.IsRelayEndpoint(from) {
		t.Error("IsRelayEndpoint doesn't recognise the forwarder's own socket")
	}

	// b replies to where the packet came from, as WireGuard would.
	if _, err := b.wg.WriteToUDP([]byte("handshake-resp"), from); err != nil {
		t.Fatal(err)
	}
	a.wg.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 2048)
	n, _, err := a.wg.ReadFromUDP(buf)
	if err != nil || string(buf[:n]) != "handshake-resp" {
		t.Fatalf("reply: %q %v", buf[:n], err)
	}
}

func TestRelayHubEnforcesPolicyAndPeers(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	ka, kb, kc := key(t), key(t), key(t)
	// Hub: c may not send to anyone.
	srv := hubServer(t, func(from, to wgtypes.Key) bool { return from != kc })
	a := newSide(t, ctx, srv.URL, ka, kb, kc)
	b := newSide(t, ctx, srv.URL, kb, ka) // b doesn't consider c a peer
	c := newSide(t, ctx, srv.URL, kc, ka, kb)

	if got, _ := send(t, c, a, "from c"); got != "" {
		t.Errorf("hub delivered from a sender its policy forbids: %q", got)
	}
	if got, _ := send(t, a, b, "a to b"); got != "a to b" {
		t.Errorf("allowed traffic not delivered: %q", got)
	}

	// Allowed by the hub but not one of b's peers: b's forwarder drops it.
	srv2 := hubServer(t, func(from, to wgtypes.Key) bool { return true })
	b2 := newSide(t, ctx, srv2.URL, kb, ka)
	c2 := newSide(t, ctx, srv2.URL, kc, kb)
	if got, _ := send(t, c2, b2, "stranger"); got != "" {
		t.Errorf("forwarder passed a packet from a non-peer to WireGuard: %q", got)
	}
}

func TestForwarderIgnoresOtherLocalSenders(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	srv := hubServer(t, func(from, to wgtypes.Key) bool { return true })
	ka, kb := key(t), key(t)
	a := newSide(t, ctx, srv.URL, ka, kb)
	b := newSide(t, ctx, srv.URL, kb, ka)

	// Some other local process writes to a's loopback socket for b.
	ep, _ := a.fwd.Endpoint(kb)
	other, _ := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	defer other.Close()
	other.WriteToUDP([]byte("injected"), ep)

	b.wg.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
	buf := make([]byte, 64)
	if n, _, err := b.wg.ReadFromUDP(buf); err == nil {
		t.Errorf("a packet from a non-WireGuard local socket was relayed: %q", buf[:n])
	}
}
