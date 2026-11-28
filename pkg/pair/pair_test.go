package pair

import (
	"encoding/hex"
	"net/http"
	"strings"

	"context"
	"github.com/I232826/Ratlines/pkg/vault"
	"net/http/httptest"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"

	"github.com/I232826/Ratlines/pkg/cert"
	"github.com/I232826/Ratlines/pkg/coord"
	"github.com/I232826/Ratlines/pkg/roles"
)

func TestPairByCode(t *testing.T) {
	anchor, _ := cert.NewSigningIdentity()
	ta, _ := cert.NewTrustAnchors([]string{anchor.PublicKeyHex()})
	owner := cert.Owner{ID: "login:rafe", Name: "rafe"}
	ownerKey, _ := cert.NewSigningIdentity()
	oc, _ := cert.SignOwnerCert(owner, ownerKey.PublicKeyHex(), []string{"desktop", "mobile"}, time.Time{}, anchor)

	// The main PC: enrolled by login, holding the owner identity.
	pcWG, _ := wgtypes.GeneratePrivateKey()
	pcSig, _ := cert.NewSigningIdentity()
	pcCert, _ := cert.SignOwnedCertificate("main-pc", pcWG.PublicKey().String(), pcSig.PublicKeyHex(), []string{"desktop"}, time.Time{}, owner, anchor)
	n := coord.Network{
		Policy:  roles.Policy{Roles: []roles.Role{{Name: "desktop"}, {Name: "mobile"}}},
		Devices: []coord.Device{{Name: "main-pc", PublicKey: pcWG.PublicKey().String(), MeshIP: "10.44.0.2", Roles: []string{"desktop"}, Owner: owner.ID}},
	}
	srv := coord.NewServer(n, "", "")
	srv.SetTrustAnchors(ta)
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()
	src := coord.NewHTTPSource(ts.URL, "main-pc", "")
	src.SetDeviceAuth(pcCert, pcSig)
	identity := &vault.Bundle{OwnerKey: hex.EncodeToString(ownerKey.Private.Seed()), OwnerCert: oc, CloudKey: strings.Repeat("ab", 32)}
	main := Main{Src: src, Owner: &cert.OwnerIdentity{Key: ownerKey, Cert: oc}, Identity: identity}

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	code, err := main.Open(ctx)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := Parse(code.String())
	if err != nil || parsed.ID() != code.ID() || parsed.Coordinator != ts.URL {
		t.Fatalf("code round trip: %v", err)
	}
	if j, _ := main.Pending(ctx, code); j != nil {
		t.Fatal("a join before anyone scanned")
	}

	// The phone scans the code and asks to join.
	phWG, _ := wgtypes.GeneratePrivateKey()
	phSig, _ := cert.NewSigningIdentity()
	phDir := t.TempDir()
	phSeal, _ := vault.LoadOrCreateSealKey(phDir)
	done := make(chan coord.PairResult, 1)
	errs := make(chan error, 1)
	go func() {
		res, err := Join(ctx, parsed, "phone", phWG.PublicKey().String(), phSig.PublicKeyHex(), phSeal.Public(), []string{"mobile"})
		if err != nil {
			errs <- err
			return
		}
		done <- res
	}()
	var j *coord.PairJoin
	for j == nil {
		time.Sleep(100 * time.Millisecond)
		if j, err = main.Pending(ctx, code); err != nil {
			t.Fatal(err)
		}
	}
	if j.Name != "phone" || j.SigningKey != phSig.PublicKeyHex() {
		t.Fatalf("join: %+v", j)
	}
	// The owner may not give a role beyond the owner certificate.
	if _, err := main.Approve(ctx, code, *j, []string{"server"}); err == nil {
		t.Fatal("approved a role the owner may not give")
	}
	ip, err := main.Approve(ctx, code, *j, nil)
	if err != nil || ip == "" {
		t.Fatalf("approve: %q %v", ip, err)
	}
	select {
	case res := <-done:
		if res.MeshIP != ip || res.Cert.Verify(ta) != nil || res.Cert.Owner != owner.ID {
			t.Fatalf("result: %+v", res)
		}
		// The identity came along, sealed to the phone alone.
		got, err := phSeal.Open(res.Identity)
		if err != nil || got.CloudKey != identity.CloudKey || got.OwnerKey != identity.OwnerKey {
			t.Fatalf("identity: %v", err)
		}
		if err := got.Install(phDir); err != nil {
			t.Fatal(err)
		}
		if k, err := vault.CloudKey(phDir); err != nil || hex.EncodeToString(k[:]) != identity.CloudKey {
			t.Fatalf("the phone can't open the cloud: %v", err)
		}
	case err := <-errs:
		t.Fatal(err)
	case <-ctx.Done():
		t.Fatal("timed out")
	}

	// A second scan of the same code finds nothing (handed over once), and a
	// code nobody opened can't be joined.
	if _, err := Join(ctx, parsed, "evil", phWG.PublicKey().String(), phSig.PublicKeyHex(), "", nil); err == nil {
		t.Fatal("the code worked twice")
	}
	if _, err := Join(ctx, NewCode(ts.URL), "evil", phWG.PublicKey().String(), phSig.PublicKeyHex(), "", nil); err == nil {
		t.Fatal("a made-up code worked")
	}
}

func TestForgedJoinIgnored(t *testing.T) {
	code := NewCode("http://coord")
	j := coord.PairJoin{Name: "phone", WireGuardKey: "k", SigningKey: "s"}
	j.MAC = NewCode("http://coord").JoinMAC(j) // another secret
	if j.MAC == code.JoinMAC(j) {
		t.Fatal("MACs from different secrets match")
	}
}

func TestInviteAFriend(t *testing.T) {
	anchor, _ := cert.NewSigningIdentity()
	ta, _ := cert.NewTrustAnchors([]string{anchor.PublicKeyHex()})
	rafe := cert.Owner{ID: "login:rafe", Name: "rafe"}
	rafeKey, _ := cert.NewSigningIdentity()
	oc, _ := cert.SignOwnerCert(rafe, rafeKey.PublicKeyHex(), []string{"desktop", "mobile"}, time.Time{}, anchor)
	pcWG, _ := wgtypes.GeneratePrivateKey()
	pcSig, _ := cert.NewSigningIdentity()
	pcCert, _ := cert.SignDeviceCert("rafe-pc", pcWG.PublicKey().String(), pcSig.PublicKeyHex(), []string{"desktop"}, time.Time{}, oc, rafeKey)
	n := coord.Network{
		Policy:  roles.Policy{Roles: []roles.Role{{Name: "desktop"}, {Name: "mobile"}}},
		Devices: []coord.Device{{Name: "rafe-pc", PublicKey: pcWG.PublicKey().String(), MeshIP: "10.44.0.2", Roles: []string{"desktop"}, Owner: rafe.ID}},
	}
	srv := coord.NewServer(n, "", "")
	srv.SetTrustAnchors(ta)
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()
	src := coord.NewHTTPSource(ts.URL, "rafe-pc", "")
	src.SetDeviceAuth(pcCert, pcSig)
	main := Main{Src: src, Owner: &cert.OwnerIdentity{Key: rafeKey, Cert: oc}}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	code := NewCode(ts.URL)
	code.Invite = true
	if err := main.OpenInvite(ctx, code, 3); err != nil {
		t.Fatal(err)
	}
	parsed, err := Parse(code.String())
	if err != nil || !parsed.Invite || !strings.HasPrefix(code.String(), "ratlines-invite:v1:") {
		t.Fatalf("invite code: %v", err)
	}
	// A pairing code isn't taken as an invite.
	if _, err := JoinInvite(ctx, NewCode(ts.URL), "x", "k", "s", "o"); err == nil {
		t.Fatal("a pairing code worked as an invite")
	}

	// Mara's new laptop makes her owner key itself.
	maraKey, _ := cert.NewSigningIdentity()
	lapWG, _ := wgtypes.GeneratePrivateKey()
	lapSig, _ := cert.NewSigningIdentity()
	got := make(chan cert.OwnerCert, 1)
	errs := make(chan error, 1)
	go func() {
		c, err := JoinInvite(ctx, parsed, "mara-laptop", lapWG.PublicKey().String(), lapSig.PublicKeyHex(), maraKey.PublicKeyHex())
		if err != nil {
			errs <- err
			return
		}
		got <- c
	}()
	var j *coord.PairJoin
	for j == nil {
		time.Sleep(100 * time.Millisecond)
		if j, err = main.Pending(ctx, code); err != nil {
			t.Fatal(err)
		}
	}
	// Rafe's device answers by itself, as the invite said.
	if _, err := main.ApproveInvite(ctx, code, *j, "mara", []string{"desktop", "server"}); err == nil {
		t.Fatal("gave a role rafe doesn't have")
	}
	if _, err := main.ApproveInvite(ctx, code, *j, "mara", []string{"desktop"}); err != nil {
		t.Fatal(err)
	}
	var mara cert.OwnerCert
	select {
	case mara = <-got:
	case err := <-errs:
		t.Fatal(err)
	case <-ctx.Done():
		t.Fatal("timed out")
	}
	if mara.Verify(ta) != nil || mara.OwnerName != "mara" || mara.Owner != cert.UserOwnerID(maraKey) {
		t.Fatalf("mara's certificate: %+v", mara)
	}
	// Her laptop signs its own certificate and registers.
	dc, err := cert.SignDeviceCert("mara-laptop", lapWG.PublicKey().String(), lapSig.PublicKeyHex(), []string{"desktop"}, time.Time{}, mara, maraKey)
	if err != nil {
		t.Fatal(err)
	}
	lap := coord.NewHTTPSource(ts.URL, "mara-laptop", "")
	lap.SetDeviceAuth(dc, lapSig)
	resp, err := lap.Request(ctx, http.MethodPost, "/v1/register", nil)
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("register: %v %v", err, resp.Status)
	}
	resp.Body.Close()
	// The invite was used up.
	other, _ := cert.NewSigningIdentity()
	if _, err := JoinInvite(ctx, parsed, "evil", "k", "s", other.PublicKeyHex()); err == nil {
		t.Fatal("the invite worked twice")
	}
}
