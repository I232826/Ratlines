package node

import (
	"net/netip"
	"testing"

	"github.com/I232826/Ratlines/pkg/coord"
)

func TestChooseEndpoint(t *testing.T) {
	lan := []netip.Prefix{netip.MustParsePrefix("192.168.178.20/24")}
	me := coord.Device{Name: "me", Endpoint: "203.0.113.7:51820"}

	cases := []struct {
		name string
		peer coord.Device
		want string
	}{
		{"same NAT, LAN address on my subnet -> LAN",
			coord.Device{Endpoint: "203.0.113.7:41000", LocalEndpoints: []string{"10.9.9.9:51820", "192.168.178.30:51820"}},
			"192.168.178.30:51820"},
		{"same NAT, LAN address on a subnet I'm not on -> public",
			coord.Device{Endpoint: "203.0.113.7:41000", LocalEndpoints: []string{"10.9.9.9:51820"}},
			"203.0.113.7:41000"},
		{"different NAT, identical private range -> public (not a stranger's LAN)",
			coord.Device{Endpoint: "198.51.100.4:51820", LocalEndpoints: []string{"192.168.178.30:51820"}},
			"198.51.100.4:51820"},
		{"no LAN addresses -> public",
			coord.Device{Endpoint: "203.0.113.7:41000"},
			"203.0.113.7:41000"},
		{"unknown endpoint stays unknown",
			coord.Device{},
			""},
	}
	for _, c := range cases {
		if got := chooseEndpoint(me, c.peer, lan); got != c.want {
			t.Errorf("%s: got %q, want %q", c.name, got, c.want)
		}
	}

	// I don't know my own public endpoint yet: never guess LAN.
	peer := coord.Device{Endpoint: "203.0.113.7:41000", LocalEndpoints: []string{"192.168.178.30:51820"}}
	if got := chooseEndpoint(coord.Device{}, peer, lan); got != peer.Endpoint {
		t.Errorf("unknown own endpoint: got %q, want public %q", got, peer.Endpoint)
	}
}

func TestLocalEndpoints(t *testing.T) {
	got := localEndpoints([]netip.Prefix{netip.MustParsePrefix("192.168.1.5/24")}, 51820)
	if len(got) != 1 || got[0] != "192.168.1.5:51820" {
		t.Fatalf("got %v", got)
	}
}
