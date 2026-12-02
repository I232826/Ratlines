package node

import (
	"testing"

	"github.com/I232826/Ratlines/pkg/coord"
	"github.com/I232826/Ratlines/pkg/roles"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

// A quiet device isn't pinged by others' devices, nor does it ping them;
// its owner's own go on.
func TestQuietPeers(t *testing.T) {
	key := func() string { k, _ := wgtypes.GeneratePrivateKey(); return k.PublicKey().String() }
	dev := func(name, ip, owner string, quiet bool) coord.Device {
		return coord.Device{Name: name, PublicKey: key(), MeshIP: ip, Roles: []string{"member"}, Owner: owner, Quiet: quiet}
	}
	n := coord.Network{Policy: roles.Policy{Roles: []roles.Role{{Name: "member", Rules: []roles.Rule{{To: []string{"member"}}}}}},
		Devices: []coord.Device{dev("pc", "10.44.0.1", "a", true), dev("server", "10.44.0.2", "a", false), dev("friend", "10.44.0.3", "b", false)}}
	quiet := func(self string) map[string]bool {
		ps, err := BuildPeers(n, self, PeerOptions{})
		if err != nil {
			t.Fatal(err)
		}
		out := map[string]bool{}
		for _, p := range ps {
			for _, d := range n.Devices {
				if d.PublicKey == p.PublicKey.String() {
					out[d.Name] = p.Quiet
				}
			}
		}
		return out
	}
	if q := quiet("pc"); q["server"] || !q["friend"] {
		t.Fatal(q)
	}
	if q := quiet("friend"); !q["pc"] || q["server"] {
		t.Fatal(q)
	}
	if q := quiet("server"); q["pc"] || q["friend"] {
		t.Fatal(q)
	}
}
