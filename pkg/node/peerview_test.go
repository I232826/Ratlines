package node

import (
	"net"
	"testing"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"

	"github.com/I232826/Ratlines/pkg/coord"
	"github.com/I232826/Ratlines/pkg/roles"
)

func key(t *testing.T) string {
	t.Helper()
	k, err := wgtypes.GeneratePrivateKey()
	if err != nil {
		t.Fatalf("GeneratePrivateKey: %v", err)
	}
	return k.PublicKey().String()
}

func net4(t *testing.T) (coord.Network, map[string]string) {
	t.Helper()
	keys := map[string]string{
		"srv": key(t), "pc": key(t), "phone": key(t), "visitor": key(t),
	}
	return coord.Network{
		Policy: roles.DefaultPolicy(),
		Devices: []coord.Device{
			{Name: "srv", PublicKey: keys["srv"], MeshIP: "10.44.0.1", Endpoint: "203.0.113.1:51820", Roles: []string{"server"}},
			{Name: "pc", PublicKey: keys["pc"], MeshIP: "10.44.0.2", Roles: []string{"desktop"}},
			{Name: "phone", PublicKey: keys["phone"], MeshIP: "10.44.0.3", Roles: []string{"mobile"}},
			{Name: "visitor", PublicKey: keys["visitor"], MeshIP: "10.44.0.4", Roles: []string{"guest"}},
		},
	}, keys
}

func peerKeys(t *testing.T, n coord.Network, self string) map[string]bool {
	t.Helper()
	peers, err := BuildPeers(n, self, PeerOptions{})
	if err != nil {
		t.Fatalf("BuildPeers(%q): %v", self, err)
	}
	out := make(map[string]bool, len(peers))
	for _, p := range peers {
		out[p.PublicKey.String()] = true
	}
	return out
}

func TestBuildPeersExcludesSelf(t *testing.T) {
	n, keys := net4(t)
	if peerKeys(t, n, "pc")[keys["pc"]] {
		t.Error("device must not peer with itself")
	}
}

func TestBuildPeersEnforcesRolesLocally(t *testing.T) {
	n, keys := net4(t)

	// Guest may reach servers only — even though the unfiltered state
	// here contains every device, BuildPeers must not peer it with the
	// desktop or the phone.
	got := peerKeys(t, n, "visitor")
	if !got[keys["srv"]] {
		t.Error("guest should peer with the server")
	}
	if got[keys["pc"]] || got[keys["phone"]] {
		t.Error("guest peered with devices its roles disallow — local ACL re-check failed")
	}
}

func TestBuildPeersDropsRevoked(t *testing.T) {
	n, keys := net4(t)
	n.Revoked = []string{keys["phone"]}

	got := peerKeys(t, n, "pc")
	if got[keys["phone"]] {
		t.Error("revoked peer must not be programmed into WireGuard")
	}
	if !got[keys["srv"]] {
		t.Error("non-revoked peers should remain")
	}
}

func TestBuildPeersFailsIfSelfRevoked(t *testing.T) {
	n, keys := net4(t)
	n.Revoked = []string{keys["pc"]}

	if _, err := BuildPeers(n, "pc", PeerOptions{}); err == nil {
		t.Fatal("a revoked device should refuse to build a peer set")
	}
}

func TestBuildPeersFailsIfSelfUnknown(t *testing.T) {
	n, _ := net4(t)
	if _, err := BuildPeers(n, "ghost", PeerOptions{}); err == nil {
		t.Fatal("expected error when this device is absent from network state")
	}
}

func TestBuildPeersUsesHostRoutePerPeer(t *testing.T) {
	n, _ := net4(t)
	peers, err := BuildPeers(n, "pc", PeerOptions{})
	if err != nil {
		t.Fatalf("BuildPeers: %v", err)
	}
	for _, p := range peers {
		if len(p.AllowedIPs) != 1 {
			t.Fatalf("expected exactly one allowed IP per peer, got %d", len(p.AllowedIPs))
		}
		ones, bits := p.AllowedIPs[0].Mask.Size()
		if bits != 32 || ones != 32 {
			t.Errorf("expected /32 host route, got /%d (bits=%d) — a wider mask would let one peer claim mesh-wide traffic", ones, bits)
		}
	}
}

func TestBuildPeersCarriesEndpointWhenKnown(t *testing.T) {
	n, keys := net4(t)
	peers, err := BuildPeers(n, "pc", PeerOptions{})
	if err != nil {
		t.Fatalf("BuildPeers: %v", err)
	}
	for _, p := range peers {
		switch p.PublicKey.String() {
		case keys["srv"]:
			if p.Endpoint == nil || p.Endpoint.Port != 51820 {
				t.Error("server endpoint should have been carried through")
			}
		case keys["phone"]:
			if p.Endpoint != nil {
				t.Error("phone has no known endpoint; expected nil")
			}
		}
	}
}

func TestBuildPeersRejectsBadKey(t *testing.T) {
	n, _ := net4(t)
	n.Devices[0].PublicKey = "not-a-valid-key"
	if _, err := BuildPeers(n, "pc", PeerOptions{}); err == nil {
		t.Fatal("expected error for unparseable peer public key")
	}
}

func TestAllowedSourcesEnforcesDirection(t *testing.T) {
	n, _ := net4(t)

	ips := func(sources []string) map[string]bool {
		out := make(map[string]bool, len(sources))
		for _, s := range sources {
			out[s] = true
		}
		return out
	}

	toString := func(sources []net.IP) []string {
		out := make([]string, len(sources))
		for i, ip := range sources {
			out[i] = ip.String()
		}
		return out
	}

	// Server: desktop, mobile, guest can all reach it (guest→server is
	// in the grant). So server should allow traffic from all three.
	srvSources := ips(toString(AllowedSources(n, "srv")))
	if !srvSources["10.44.0.2"] {
		t.Error("server should accept from desktop")
	}
	if !srvSources["10.44.0.3"] {
		t.Error("server should accept from mobile")
	}
	if !srvSources["10.44.0.4"] {
		t.Error("server should accept from guest")
	}

	// Guest: only server can reach guest (server→guest is NOT in the
	// default policy), and guest has no other peers reaching it. But
	// actually, server's rules say it can reach server/desktop/mobile,
	// NOT guest. So nobody can reach guest — AllowedSources should be
	// empty.
	guestSources := AllowedSources(n, "visitor")
	if len(guestSources) != 0 {
		t.Errorf("nobody has a role granting reaching guest, got %v", guestSources)
	}
}
