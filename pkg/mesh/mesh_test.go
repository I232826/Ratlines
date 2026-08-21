package mesh

import (
	"net"
	"testing"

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
	if !cfg.ReplacePeers {
		t.Fatal("expected ReplacePeers to be true")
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
