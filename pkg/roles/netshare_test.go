package roles

import (
	"encoding/json"
	"strings"
	"testing"
)

func policyWith(t *testing.T, shares string) Policy {
	t.Helper()
	var p Policy
	if err := json.Unmarshal([]byte(`{"roles":[{"name":"owner"},{"name":"mobile"},{"name":"guest"}],"netshares":`+shares+`}`), &p); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestNetshares(t *testing.T) {
	p := policyWith(t, `[
	  {"name":"jellyfin","via":"nas-gw","kind":"port","target":"192.168.1.20","ports":["8096/tcp","8920"],"for":["owner","mobile"]},
	  {"name":"printer","via":"home","kind":"host","target":"192.168.1.30","for":["*"]},
	  {"name":"lab","via":"home","kind":"subnet","target":"192.168.50.0/24","for":["owner"]},
	  {"name":"out","via":"home","kind":"exit","for":["owner"]}]`)
	if err := p.Validate(); err != nil {
		t.Fatal(err)
	}
	jf := p.Netshares[0]
	a := jf.ShareAddress()
	if !ShareNet.Contains(a) || a != jf.ShareAddress() || jf.Prefix().Bits() != 32 {
		t.Fatalf("address %s / %s", a, jf.Prefix())
	}
	if p.Netshares[1].ShareAddress() == a {
		t.Fatal("two shares, one address")
	}
	pr, _ := jf.PortRanges()
	if len(pr) != 2 || pr[0].Proto != "tcp" || pr[1].Proto != "" || pr[1].From != 8920 {
		t.Fatalf("ports %+v", pr)
	}
	got := func(dev string, roles ...string) string {
		var n []string
		for _, s := range p.SharesFor(dev, roles) {
			n = append(n, s.Name)
		}
		return strings.Join(n, ",")
	}
	if g := got("phone", "mobile"); g != "jellyfin,printer" {
		t.Fatalf("mobile uses %q", g)
	}
	if g := got("visitor", "guest"); g != "printer" {
		t.Fatalf("guest uses %q", g)
	}
	if g := got("home", "owner"); g != "jellyfin" { // not its own shares
		t.Fatalf("home uses %q", g)
	}
	if len(p.SharesVia("home")) != 3 || p.Netshares[3].Prefix().String() != "0.0.0.0/0" {
		t.Fatal("via / exit prefix")
	}
}

func TestNetshareValidation(t *testing.T) {
	bad := map[string]string{
		"no gateway":      `[{"name":"x","kind":"host","target":"192.168.1.2","for":["*"]}]`,
		"no users":        `[{"name":"x","via":"g","kind":"host","target":"192.168.1.2"}]`,
		"unknown role":    `[{"name":"x","via":"g","kind":"host","target":"192.168.1.2","for":["ghost"]}]`,
		"bad kind":        `[{"name":"x","via":"g","kind":"teleport","for":["*"]}]`,
		"port no ports":   `[{"name":"x","via":"g","kind":"port","target":"192.168.1.2","for":["*"]}]`,
		"bad port":        `[{"name":"x","via":"g","kind":"port","target":"192.168.1.2","ports":["70000"],"for":["*"]}]`,
		"bad proto":       `[{"name":"x","via":"g","kind":"port","target":"192.168.1.2","ports":["80/sctp"],"for":["*"]}]`,
		"host with ports": `[{"name":"x","via":"g","kind":"host","target":"192.168.1.2","ports":["80"],"for":["*"]}]`,
		"subnet in mesh":  `[{"name":"x","via":"g","kind":"subnet","target":"10.44.0.0/24","for":["*"]}]`,
		"overlapping":     `[{"name":"a","via":"g","kind":"subnet","target":"192.168.0.0/16","for":["*"]},{"name":"b","via":"h","kind":"subnet","target":"192.168.1.0/24","for":["*"]}]`,
		"exit target":     `[{"name":"x","via":"g","kind":"exit","target":"1.1.1.1","for":["*"]}]`,
		"duplicate":       `[{"name":"x","via":"g","kind":"exit","for":["*"]},{"name":"x","via":"h","kind":"exit","for":["*"]}]`,
		"address clash":   `[{"name":"a","via":"g","kind":"host","target":"192.168.1.2","address":"10.45.1.1","for":["*"]},{"name":"b","via":"g","kind":"host","target":"192.168.1.3","address":"10.45.1.1","for":["*"]}]`,
	}
	for what, shares := range bad {
		if policyWith(t, shares).Validate() == nil {
			t.Errorf("%s: accepted", what)
		}
	}
}
