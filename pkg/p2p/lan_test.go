package p2p

import (
	"net/netip"
	"testing"
)

func TestLanAddr(t *testing.T) {
	nets := []netip.Prefix{netip.MustParsePrefix("192.168.1.0/24"), netip.MustParsePrefix("fd00:1::/64"), netip.MustParsePrefix("2001:db8:1:2::/64")}
	for _, c := range []struct {
		at   []string
		want string
	}{
		{[]string{"203.0.113.7"}, ""},
		{[]string{"192.168.9.5"}, ""}, // another home's
		{[]string{"203.0.113.7", "192.168.1.20"}, "192.168.1.20"},
		{[]string{"2001:db8:1:2::9", "fd00:1::9"}, "fd00:1::9"},
		{[]string{"2001:db8:1:2::9"}, "2001:db8:1:2::9"},
		{[]string{"2001:db8:9:9::9"}, ""},
	} {
		var l []netip.Addr
		for _, a := range c.at {
			l = append(l, netip.MustParseAddr(a))
		}
		got, ok := lanAddr(l, nets)
		if ok != (c.want != "") || ok && got.String() != c.want {
			t.Errorf("%v: %v %v, not %q", c.at, got, ok, c.want)
		}
	}
}
