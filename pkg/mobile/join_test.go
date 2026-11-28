package mobile

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"net/http/httptest"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"

	"github.com/I232826/Ratlines/pkg/cert"
	"github.com/I232826/Ratlines/pkg/coord"
	"github.com/I232826/Ratlines/pkg/pair"
	"github.com/I232826/Ratlines/pkg/roles"
	"github.com/I232826/Ratlines/pkg/vault"
)

// The phone joins its owner's identity with the main device's code.
func TestJoinByCode(t *testing.T) {
	anchor, _ := cert.NewSigningIdentity()
	ta, _ := cert.NewTrustAnchors([]string{anchor.PublicKeyHex()})
	owner := cert.Owner{ID: "login:rafe", Name: "rafe"}
	ownerKey, _ := cert.NewSigningIdentity()
	oc, _ := cert.SignOwnerCert(owner, ownerKey.PublicKeyHex(), []string{"desktop", "mobile"}, time.Time{}, anchor)
	pcWG, _ := wgtypes.GeneratePrivateKey()
	pcSig, _ := cert.NewSigningIdentity()
	pcCert, _ := cert.SignOwnedCertificate("main-pc", pcWG.PublicKey().String(), pcSig.PublicKeyHex(), []string{"desktop"}, time.Time{}, owner, anchor)
	srv := coord.NewServer(coord.Network{
		Policy:  roles.Policy{Roles: []roles.Role{{Name: "desktop"}, {Name: "mobile"}}},
		Devices: []coord.Device{{Name: "main-pc", PublicKey: pcWG.PublicKey().String(), MeshIP: "10.44.0.2", Roles: []string{"desktop"}, Owner: owner.ID}},
	}, "", "")
	srv.SetTrustAnchors(ta)
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()
	src := coord.NewHTTPSource(ts.URL, "main-pc", "")
	src.SetDeviceAuth(pcCert, pcSig)
	var ck [32]byte
	id := vault.Bundle{OwnerKey: hex.EncodeToString(ownerKey.Private.Seed()), OwnerCert: oc, CloudKey: hex.EncodeToString(ck[:])}
	main := pair.Main{Src: src, Owner: &cert.OwnerIdentity{Key: ownerKey, Cert: oc}, Identity: &id}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	code, err := main.Open(ctx)
	if err != nil {
		t.Fatal(err)
	}

	phoneDir := t.TempDir()
	e, err := New(phoneDir)
	if err != nil {
		t.Fatal(err)
	}
	if r := call(t, e, `{"op":"join","code":"nonsense","name":"pixel"}`); r.Error == "" {
		t.Fatal("joined with a broken code")
	}
	done := make(chan Response, 1)
	go func() {
		req, _ := json.Marshal(map[string]string{"op": "join", "code": code.String(), "name": "pixel"})
		done <- call(t, e, string(req))
	}()
	var j *coord.PairJoin
	for j == nil {
		time.Sleep(100 * time.Millisecond)
		if j, err = main.Pending(ctx, code); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := main.Approve(ctx, code, *j, []string{"mobile"}); err != nil {
		t.Fatal(err)
	}
	r := <-done
	if r.Error != "" {
		t.Fatalf("join: %s", r.Error)
	}
	cfg := ok(t, e, `{"op":"config.get"}`).(map[string]any)
	if cfg["coordinator"] != ts.URL || cfg["name"] != "pixel" {
		t.Fatalf("config after joining: %v", cfg)
	}
	k := ok(t, e, `{"op":"keys"}`).(map[string]any)
	c, _ := k["cert"].(map[string]any)
	if c == nil || c["owner"] != owner.ID || c["delegation"] == nil || c["mobile"] != true {
		t.Fatalf("the phone's certificate: %v", k["cert"])
	}
	// The identity came, without the owner key: a phone certifies nothing.
	if _, err := cert.LoadOwnerCert(phoneDir); err != nil {
		t.Fatalf("no owner certificate on the phone: %v", err)
	}
	if _, err := cert.LoadOwnerKey(phoneDir); err == nil {
		t.Fatal("the owner key went to the phone")
	}
}
