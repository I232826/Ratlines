package coord

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"ratlines/pkg/cert"
	"ratlines/pkg/roles"
)

func TestLostMode(t *testing.T) {
	anchor, _ := cert.NewSigningIdentity()
	ta, _ := cert.NewTrustAnchors([]string{anchor.PublicKeyHex()})
	rafe := cert.Owner{ID: "login:rafe", Name: "rafe"}
	ownerKey, _ := cert.NewSigningIdentity()
	oc, _ := cert.SignOwnerCert(rafe, ownerKey.PublicKeyHex(), []string{"desktop"}, time.Time{}, anchor)
	n := Network{Policy: roles.Policy{Roles: []roles.Role{{Name: "desktop", Rules: []roles.Rule{{To: []string{"desktop"}}}}}}}
	an := &authNet{t: t, certs: map[string]cert.Certificate{}, keys: map[string]*cert.SigningIdentity{}}
	for i, d := range []struct{ name, owner string }{{"pc", "login:rafe"}, {"phone", "login:rafe"}, {"laptop", "login:rafe"}, {"eve-pc", "login:eve"}} {
		k, _ := cert.NewSigningIdentity()
		wg := "key" + d.name
		c, _ := cert.SignOwnedCertificate(d.name, wg, k.PublicKeyHex(), []string{"desktop"}, time.Time{}, cert.Owner{ID: d.owner}, anchor)
		an.certs[d.name], an.keys[d.name] = c, k
		n.Devices = append(n.Devices, Device{Name: d.name, PublicKey: wg, MeshIP: "10.44.0." + string(rune('2'+i)), Roles: []string{"desktop"}, Owner: d.owner})
	}
	an.srv = NewServer(n, "admintok", "")
	an.srv.SetTrustAnchors(ta)
	an.ts = httptest.NewServer(an.srv.Handler())
	defer an.ts.Close()
	cutOff := func(name string) bool { d, _ := an.srv.net.Device(name); return an.srv.net.IsCutOff(d.PublicKey) }

	wantStatus(t, "someone else's device", an.as("eve-pc", "POST", "/v1/lost", map[string]string{"device": "phone"}), 403)
	wantStatus(t, "itself", an.as("phone", "POST", "/v1/lost", map[string]string{"device": "phone"}), 400)
	if cutOff("phone") {
		t.Fatal("cut off by a refused report")
	}

	// The thief, holding the phone, reports the pc lost first.
	wantStatus(t, "phone reports pc", an.as("phone", "POST", "/v1/lost", map[string]string{"device": "pc", "reason": "stolen"}), 200)
	if !cutOff("pc") || cutOff("phone") {
		t.Fatal("pc should be cut off")
	}
	// The pc is cut off, but may report the device that reported it.
	wantStatus(t, "pc can't report the laptop", an.as("pc", "POST", "/v1/lost", map[string]string{"device": "laptop"}), 403)
	resp := an.as("pc", "POST", "/v1/lost", map[string]string{"device": "phone"})
	var out struct{ Mutual bool }
	json.NewDecoder(resp.Body).Decode(&out)
	if resp.StatusCode != 200 || !out.Mutual || !cutOff("phone") || !cutOff("pc") {
		t.Fatalf("mutual report: %d %+v", resp.StatusCode, out)
	}
	// The owner sees both; others don't.
	var list []Lost
	json.NewDecoder(an.as("laptop", "GET", "/v1/lost", nil).Body).Decode(&list)
	if len(list) != 2 {
		t.Fatalf("owner's list: %+v", list)
	}
	list = nil
	json.NewDecoder(an.as("eve-pc", "GET", "/v1/lost", nil).Body).Decode(&list)
	if len(list) != 0 {
		t.Fatalf("eve sees: %+v", list)
	}

	// The owner key decides: keep the pc, the phone stays lost.
	resolve := func(st LostStatement, key *cert.SigningIdentity, c cert.OwnerCert) *http.Response {
		raw, _ := json.Marshal(map[string]any{"statement": st, "owner_cert": c, "sig": SignLostStatement(st, key)})
		r, _ := http.Post(an.ts.URL+"/v1/lost/resolve", "application/json", bytes.NewReader(raw))
		return r
	}
	st := LostStatement{Owner: "login:rafe", Keep: []string{"pc"}, Lost: []string{"phone"}, At: time.Now().Unix()}
	thiefKey, _ := cert.NewSigningIdentity()
	wantStatus(t, "signed by another key", resolve(st, thiefKey, oc), 403)
	wantStatus(t, "eve's device in it", resolve(LostStatement{Owner: "login:rafe", Keep: []string{"eve-pc"}, At: time.Now().Unix()}, ownerKey, oc), 403)
	old := st
	old.At = time.Now().Add(-time.Hour).Unix()
	wantStatus(t, "an old statement", resolve(old, ownerKey, oc), 403)
	wantStatus(t, "the owner decides", resolve(st, ownerKey, oc), 200)
	if cutOff("pc") || !cutOff("phone") {
		t.Fatal("pc should be back, phone still lost")
	}
	wantStatus(t, "replayed", resolve(st, ownerKey, oc), 403)
	list = nil
	json.NewDecoder(an.as("pc", "GET", "/v1/lost", nil).Body).Decode(&list)
	if len(list) != 1 || list[0].Name != "phone" {
		t.Fatalf("after resolving: %+v", list)
	}
	// The lost device learns it, in its own view of the network.
	if v := FilterFor(an.srv.net, "phone"); len(v.Lost) != 1 {
		t.Fatalf("the phone's view: %+v", v.Lost)
	}
}
