package coord

import (
	"net/http/httptest"
	"testing"
	"time"

	"github.com/I232826/ratlines/pkg/cert"
	"github.com/I232826/ratlines/pkg/roles"
	"github.com/I232826/ratlines/pkg/verify"
)

func TestAddressAttestation(t *testing.T) {
	anchor, _ := cert.NewSigningIdentity()
	ta, _ := cert.NewTrustAnchors([]string{anchor.PublicKeyHex()})
	n := Network{Policy: roles.Policy{
		Roles:     []roles.Role{{Name: "server", Capabilities: []roles.Capability{roles.CapAttest}}, {Name: "desktop"}},
		Profile:   roles.Profile{Preset: "community"},
		Verifiers: []roles.Verifier{{Owner: "login:v"}},
	}}
	an := &authNet{t: t, certs: map[string]cert.Certificate{}, keys: map[string]*cert.SigningIdentity{}}
	devs := []struct{ name, owner, role string }{
		{"a1", "login:a", "server"}, {"a2", "login:a", "server"}, {"b1", "login:b", "server"},
		{"c1", "login:c", "server"}, {"u1", "login:u", "server"}, {"relay", "login:x", "desktop"},
	}
	for i, d := range devs {
		k, _ := cert.NewSigningIdentity()
		c, _ := cert.SignOwnedCertificate(d.name, "key"+d.name, k.PublicKeyHex(), []string{d.role}, time.Time{}, cert.Owner{ID: d.owner}, anchor)
		an.certs[d.name], an.keys[d.name] = c, k
		n.Devices = append(n.Devices, Device{Name: d.name, PublicKey: "key" + d.name, MeshIP: "10.44.0." + string(rune('2'+i)), Roles: []string{d.role}, Owner: d.owner})
	}
	for _, o := range []string{"login:a", "login:b", "login:c"} { // u is not verified
		n.Verifications = append(n.Verifications, Verification{Statement: verify.Statement{Subject: o, Verifier: "login:v"}})
	}
	an.srv = NewServer(n, "admintok", "")
	an.srv.SetTrustAnchors(ta)
	an.ts = httptest.NewServer(an.srv.Handler())
	defer an.ts.Close()
	attested := func() string { d, _ := an.srv.net.Device("relay"); return d.Attested }
	seen := map[string]string{"relay": "203.0.113.5"}

	wantStatus(t, "a desktop can't attest", an.as("relay", "POST", "/v1/attest", map[string]string{"a1": "1.2.3.4"}), 403)
	wantStatus(t, "a1", an.as("a1", "POST", "/v1/attest", seen), 204)
	wantStatus(t, "a2 (same person)", an.as("a2", "POST", "/v1/attest", seen), 204)
	wantStatus(t, "u1 (not verified)", an.as("u1", "POST", "/v1/attest", seen), 204)
	wantStatus(t, "b1", an.as("b1", "POST", "/v1/attest", seen), 204)
	if attested() != "" {
		t.Fatal("attested by two people (and an unverified one)")
	}
	wantStatus(t, "c1 says another address", an.as("c1", "POST", "/v1/attest", map[string]string{"relay": "198.51.100.9"}), 204)
	if attested() != "" {
		t.Fatal("three people, but not the same address")
	}
	wantStatus(t, "c1", an.as("c1", "POST", "/v1/attest", seen), 204)
	if attested() != "203.0.113.5" {
		t.Fatalf("three verified people agree: %q", attested())
	}
}
