package coord

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/I232826/ratlines/pkg/cert"
	"github.com/I232826/ratlines/pkg/roles"
)

// lostNet is rafe's pc, phone and laptop, and eve's pc, with rafe's
// owner key.
func lostNet(t *testing.T) (*authNet, *cert.SigningIdentity, cert.OwnerCert) {
	t.Helper()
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
	t.Cleanup(an.ts.Close)
	return an, ownerKey, oc
}

func TestLostMode(t *testing.T) {
	an, ownerKey, oc := lostNet(t)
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

func TestCommunityAlerts(t *testing.T) {
	an, ownerKey, oc := lostNet(t)
	raise := func(dev, device, audience string) *http.Response {
		return an.as(dev, "POST", "/v1/alerts", map[string]string{"device": device, "message": "my phone was taken near the station", "audience": audience})
	}
	wantStatus(t, "not lost yet", raise("pc", "phone", "own"), 409)
	wantStatus(t, "report lost", an.as("pc", "POST", "/v1/lost", map[string]string{"device": "phone"}), 200)
	wantStatus(t, "no owner certificate published yet", raise("pc", "phone", "own"), 409)
	wantStatus(t, "publish the owner cert", an.as("laptop", "POST", "/v1/lost/owner-cert", oc), 204)
	wantStatus(t, "eve can't raise rafe's alert", raise("eve-pc", "phone", "own"), 403)
	wantStatus(t, "friends network: not to everyone", raise("pc", "phone", "network"), 403)

	// Own devices only: eve doesn't see it.
	resp := raise("pc", "phone", "own")
	var a Alert
	json.NewDecoder(resp.Body).Decode(&a)
	if resp.StatusCode != 200 || a.OwnerKey != ownerKey.PublicKeyHex() {
		t.Fatalf("raise: %d %+v", resp.StatusCode, a)
	}
	var seen []Alert
	json.NewDecoder(an.as("eve-pc", "GET", "/v1/alerts", nil).Body).Decode(&seen)
	if len(seen) != 0 {
		t.Fatalf("eve sees an own-devices alert: %+v", seen)
	}
	wantStatus(t, "close it", an.as("laptop", "DELETE", "/v1/alerts/"+a.ID, nil), 204)

	// A community network: everyone sees it and can reply, only the owner reads replies.
	an.srv.net.Policy.Profile.Preset = "community"
	resp = raise("pc", "phone", "network")
	json.NewDecoder(resp.Body).Decode(&a)
	seen = nil
	json.NewDecoder(an.as("eve-pc", "GET", "/v1/alerts", nil).Body).Decode(&seen)
	if len(seen) != 1 || seen[0].Device != "phone" {
		t.Fatalf("eve should see it: %+v", seen)
	}
	if v := FilterFor(an.srv.net, "eve-pc"); len(v.Alerts) != 1 {
		t.Fatal("not in eve's view of the network")
	}
	wantStatus(t, "eve replies", an.as("eve-pc", "POST", "/v1/alerts/"+a.ID+"/replies", map[string][]byte{"sealed": []byte("sealed-bytes")}), 204)
	wantStatus(t, "eve can't read replies", an.as("eve-pc", "GET", "/v1/alerts/"+a.ID+"/replies", nil), 404)
	wantStatus(t, "eve can't change it", an.as("eve-pc", "PUT", "/v1/alerts/"+a.ID, map[string]string{"message": "nothing to see"}), 404)
	var replies []Reply
	json.NewDecoder(an.as("laptop", "GET", "/v1/alerts/"+a.ID+"/replies", nil).Body).Decode(&replies)
	if len(replies) != 1 || replies[0].From != "eve-pc" {
		t.Fatalf("replies: %+v", replies)
	}
	wantStatus(t, "update", an.as("pc", "PUT", "/v1/alerts/"+a.ID, map[string]string{"message": "seen at the market"}), 204)
}
