package pair

import (
	"encoding/hex"
	"strings"

	"context"
	"net/http/httptest"
	"ratlines/pkg/vault"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"

	"ratlines/pkg/cert"
	"ratlines/pkg/coord"
	"ratlines/pkg/roles"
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
