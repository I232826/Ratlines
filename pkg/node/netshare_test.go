package node

import (
	"encoding/json"
	"net/netip"
	"slices"
	"strings"
	"testing"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"

	"github.com/I232826/Ratlines/pkg/coord"
)

func shareNet(t *testing.T) (coord.Network, map[string]string) {
	t.Helper()
	keys := map[string]string{}
	var devs []string
	for i, n := range []string{"gw", "phone", "guest", "desk"} {
		k, _ := wgtypes.GeneratePrivateKey()
		keys[n] = k.PublicKey().String()
		role := map[string]string{"gw": "server", "phone": "mobile", "guest": "guest", "desk": "desktop"}[n]
		devs = append(devs, `{"name":"`+n+`","public_key":"`+keys[n]+`","mesh_ip":"10.44.0.`+string(rune('1'+i))+`","roles":["`+role+`"]}`)
	}
	raw := `{"policy":{"roles":[{"name":"server"},{"name":"mobile"},{"name":"guest","rules":[{"to":["server"]}]},{"name":"desktop"}],
	  "netshares":[{"name":"jellyfin","via":"gw","kind":"port","target":"192.168.1.20","ports":["8096"],"for":["mobile"]},
	               {"name":"lan","via":"gw","kind":"subnet","target":"192.168.1.0/24","for":["desktop"]},
	               {"name":"out","via":"gw","kind":"exit","for":["mobile","desktop"]}]},
	  "devices":[` + strings.Join(devs, ",") + `]}`
	var n coord.Network
	if err := json.Unmarshal([]byte(raw), &n); err != nil {
		t.Fatal(err)
	}
	if err := n.Policy.Validate(); err != nil {
		t.Fatal(err)
	}
	return n, keys
}

func TestShareTunnelsAndRoutes(t *testing.T) {
	n, keys := shareNet(t)
	// No role rules between phone and gw, but phone uses a share via gw.
	phone, _ := n.Device("phone")
	gw, _ := n.Device("gw")
	if !coord.CanShareTunnel(n.Policy, phone, gw) {
		t.Fatal("share user has no tunnel to its gateway")
	}
	// Peers: the phone's tunnel to gw carries the share address, and the
	// exit's 0/0 only when that exit is chosen.
	allowed := func(exit string) []string {
		peers, err := BuildPeers(n, "phone", PeerOptions{Exit: exit})
		if err != nil {
			t.Fatal(err)
		}
		for _, p := range peers {
			if p.PublicKey.String() == keys["gw"] {
				var out []string
				for _, a := range p.AllowedIPs {
					out = append(out, a.String())
				}
				return out
			}
		}
		t.Fatal("no gw peer")
		return nil
	}
	jf := n.Policy.Netshares[0].ShareAddress().String() + "/32"
	if a := allowed(""); !slices.Contains(a, jf) || slices.Contains(a, "0.0.0.0/0") || slices.Contains(a, "192.168.1.0/24") {
		t.Fatalf("phone's tunnel to gw: %v", a)
	}
	if a := allowed("out"); !slices.Contains(a, "0.0.0.0/0") {
		t.Fatalf("chosen exit missing: %v", a)
	}
	if r := ShareRoutes(n, "phone"); len(r) != 1 || r[0] != netip.MustParsePrefix(jf) {
		t.Fatalf("phone routes %v", r)
	}
	if r := ShareRoutes(n, "desk"); len(r) != 1 || r[0].String() != "192.168.1.0/24" {
		t.Fatalf("desk routes %v", r)
	}
	if r := ShareRoutes(n, "guest"); len(r) != 0 {
		t.Fatalf("guest got routes %v", r)
	}
	// The gateway knows exactly who may use what.
	_, users := ShareUsers(n, "gw")
	if len(users["jellyfin"]) != 1 || users["jellyfin"][0].String() != "10.44.0.2" || len(users["lan"]) != 1 || len(users["out"]) != 2 {
		t.Fatalf("users %v", users)
	}
}
