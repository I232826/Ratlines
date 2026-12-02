package mesh

import (
	"net"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

func mustKey(t *testing.T) wgtypes.Key {
	t.Helper()
	k, err := wgtypes.GeneratePrivateKey()
	if err != nil {
		t.Fatalf("GeneratePrivateKey: %v", err)
	}
	return k
}

func TestBuildWGConfigRequiresInterfaceName(t *testing.T) {
	_, err := BuildWGConfig(DeviceConfig{PrivateKey: mustKey(t)})
	if err == nil {
		t.Fatal("expected error for missing interface name, got nil")
	}
}

func TestBuildWGConfigRequiresPeerPublicKey(t *testing.T) {
	_, cidr, _ := net.ParseCIDR("10.0.0.2/32")
	_, err := BuildWGConfig(DeviceConfig{
		InterfaceName: "wg0",
		PrivateKey:    mustKey(t),
		Peers: []Peer{
			{AllowedIPs: []net.IPNet{*cidr}},
		},
	})
	if err == nil {
		t.Fatal("expected error for peer missing public key, got nil")
	}
}

func TestBuildWGConfigRequiresPeerAllowedIPs(t *testing.T) {
	_, err := BuildWGConfig(DeviceConfig{
		InterfaceName: "wg0",
		PrivateKey:    mustKey(t),
		Peers: []Peer{
			{PublicKey: mustKey(t)},
		},
	})
	if err == nil {
		t.Fatal("expected error for peer missing allowed IPs, got nil")
	}
}

func TestBuildWGConfigHappyPath(t *testing.T) {
	priv := mustKey(t)
	peerKey := mustKey(t)
	_, cidr, _ := net.ParseCIDR("10.0.0.2/32")
	endpoint := &net.UDPAddr{IP: net.ParseIP("203.0.113.5"), Port: 51820}

	cfg, err := BuildWGConfig(DeviceConfig{
		InterfaceName: "wg0",
		PrivateKey:    priv,
		ListenPort:    51820,
		Peers: []Peer{
			{PublicKey: peerKey, Endpoint: endpoint, AllowedIPs: []net.IPNet{*cidr}},
		},
	})
	if err != nil {
		t.Fatalf("BuildWGConfig: %v", err)
	}

	if cfg.PrivateKey == nil || *cfg.PrivateKey != priv {
		t.Fatal("private key not carried through")
	}
	if cfg.ListenPort == nil || *cfg.ListenPort != 51820 {
		t.Fatal("listen port not carried through")
	}
	if cfg.ReplacePeers {
		t.Fatal("ReplacePeers must be false: it drops live sessions and learned endpoints on every sync")
	}
	if len(cfg.Peers) != 1 {
		t.Fatalf("got %d peers, want 1", len(cfg.Peers))
	}
	p := cfg.Peers[0]
	if p.PublicKey != peerKey {
		t.Fatal("peer public key not carried through")
	}
	if p.Endpoint != endpoint {
		t.Fatal("peer endpoint not carried through")
	}
	if p.PersistentKeepaliveInterval == nil || *p.PersistentKeepaliveInterval != DefaultPersistentKeepalive {
		t.Fatal("expected default persistent keepalive to be set")
	}
	if !p.ReplaceAllowedIPs {
		t.Fatal("expected ReplaceAllowedIPs to be true")
	}
}

func TestPrunePeersRemovesOnlyStale(t *testing.T) {
	keep, stale := mustKey(t), mustKey(t)
	cfg := wgtypes.Config{Peers: []wgtypes.PeerConfig{{PublicKey: keep}}}

	PrunePeers(&cfg, []wgtypes.Key{keep, stale})

	if len(cfg.Peers) != 2 {
		t.Fatalf("got %d peer entries, want 2 (keep + remove stale)", len(cfg.Peers))
	}
	if cfg.Peers[0].PublicKey != keep || cfg.Peers[0].Remove {
		t.Fatal("wanted peer must be kept, not removed")
	}
	if cfg.Peers[1].PublicKey != stale || !cfg.Peers[1].Remove {
		t.Fatal("stale peer must get a removal entry")
	}
}

func TestPrunePeersNoopWhenInSync(t *testing.T) {
	a := mustKey(t)
	cfg := wgtypes.Config{Peers: []wgtypes.PeerConfig{{PublicKey: a}}}
	PrunePeers(&cfg, []wgtypes.Key{a})
	if len(cfg.Peers) != 1 {
		t.Fatalf("got %d peer entries, want 1", len(cfg.Peers))
	}
}

func TestKeepLiveEndpointsPreservesRoamedEndpoint(t *testing.T) {
	live, stale, fresh := mustKey(t), mustKey(t), mustKey(t)
	now := time.Now()
	guess := &net.UDPAddr{IP: net.ParseIP("198.18.0.2"), Port: 51820}
	roamed := &net.UDPAddr{IP: net.ParseIP("198.18.0.2"), Port: 61001}

	cfg := wgtypes.Config{Peers: []wgtypes.PeerConfig{
		{PublicKey: live, Endpoint: guess},
		{PublicKey: stale, Endpoint: guess},
		{PublicKey: fresh, Endpoint: guess},
	}}
	current := []wgtypes.Peer{
		{PublicKey: live, Endpoint: roamed, LastHandshakeTime: now.Add(-30 * time.Second)},
		{PublicKey: stale, Endpoint: roamed, LastHandshakeTime: now.Add(-10 * time.Minute)},
		// fresh: not on the device yet
	}
	KeepLiveEndpoints(&cfg, current, now, nil)

	if cfg.Peers[0].Endpoint != nil {
		t.Error("live session: endpoint must be left alone so WireGuard keeps the roamed address")
	}
	if cfg.Peers[1].Endpoint != guess {
		t.Error("stale session: the coordinator's endpoint should be (re)applied")
	}
	if cfg.Peers[2].Endpoint != guess {
		t.Error("new peer: the coordinator's endpoint should be applied")
	}
}

// A peer on this device's own network is gone to there, live session or not.
func TestMoveToTheCommonNetwork(t *testing.T) {
	k := mustKey(t)
	at := &net.UDPAddr{IP: net.ParseIP("203.0.113.9"), Port: 4001}
	lan := &net.UDPAddr{IP: net.ParseIP("192.168.1.20"), Port: 4001}
	now := time.Now()
	current := []wgtypes.Peer{{PublicKey: k, Endpoint: at, LastHandshakeTime: now.Add(-time.Second)}}
	for _, move := range []bool{false, true} {
		cfg := DeviceConfig{InterfaceName: "rat0", Peers: []Peer{{PublicKey: k, Endpoint: lan, AllowedIPs: []net.IPNet{{IP: net.ParseIP("10.44.0.2"), Mask: net.CIDRMask(32, 32)}}, Move: move}}}
		wg, err := BuildWGConfig(cfg)
		if err != nil {
			t.Fatal(err)
		}
		KeepLiveEndpoints(&wg, current, now, cfg.Moving())
		if got := wg.Peers[0].Endpoint != nil; got != move {
			t.Fatalf("move %v: %v", move, wg.Peers[0].Endpoint)
		}
	}
}
