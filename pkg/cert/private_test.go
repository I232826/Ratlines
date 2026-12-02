package cert

import (
	"testing"
	"time"
)

func TestPrivateNetwork(t *testing.T) {
	ResetRetired()
	defer ResetRetired()
	key := func() *SigningIdentity {
		k, err := NewSigningIdentity()
		if err != nil {
			t.Fatal(err)
		}
		return k
	}
	k0 := key()
	me := Owner{ID: UserOwnerID(k0), Name: "rafe"}
	oc0, err := SignOwnerCert(me, k0.PublicKeyHex(), []string{"member"}, time.Time{}, k0)
	if err != nil {
		t.Fatal(err)
	}
	ta, err := PrivateAnchors(k0.PublicKeyHex(), me.ID)
	if err != nil {
		t.Fatal(err)
	}
	device := func(name string, oc OwnerCert, k *SigningIdentity) Certificate {
		c, err := SignDeviceCert(name, "wg-"+name, key().PublicKeyHex(), []string{"member"}, time.Time{}, oc, k)
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	pc, laptop := device("pc", oc0, k0), device("laptop", oc0, k0)
	for _, c := range []Certificate{pc, laptop} {
		if err := c.Verify(ta); err != nil {
			t.Fatalf("%s: %v", c.Name, err)
		}
	}

	// Nobody else, even invited by the owner's own key or signed by it directly.
	fk := key()
	foc, err := InviteOwnerCert("friend", fk.PublicKeyHex(), []string{"member"}, time.Time{}, oc0, k0)
	if err != nil {
		t.Fatal(err)
	}
	if device("friends", foc, fk).Verify(ta) == nil || foc.Verify(ta) == nil {
		t.Fatal("an invited person counts in a private network")
	}
	direct, _ := SignOwnedCertificate("direct", "wg-direct", key().PublicKeyHex(), []string{"member"}, time.Time{}, me, k0)
	if direct.Verify(ta) == nil {
		t.Fatal("a certificate around the owner certificate counts")
	}

	// The laptop is lost: a new key, twice, without any other key.
	succeed := func(oc OwnerCert, old *SigningIdentity, keep []string) (OwnerCert, *SigningIdentity, Succession) {
		nk := key()
		nc, err := SucceedOwnerCert(oc, nk.PublicKeyHex(), HandOver(old, oc.Owner, nk.PublicKeyHex()), old, nil)
		if err != nil {
			t.Fatal(err)
		}
		x, err := NewSuccession(old, nk, nc, keep)
		if err != nil {
			t.Fatal(err)
		}
		return nc, nk, x
	}
	oc1, k1, x1 := succeed(oc0, k0, []string{"device:wg-pc"})
	thief, tk, tx := succeed(oc0, k0, []string{"device:wg-laptop"}) // the thief has k0 too
	if ok, err := Accept(x1, ta); !ok || err != nil {
		t.Fatal(ok, err)
	}
	oc2, k2, x2 := succeed(oc1, k1, nil)
	if oc2.Root() != k0.PublicKeyHex() || !oc2.SelfRooted() {
		t.Fatal("the root changed")
	}
	if device("thiefs", thief, tk).Verify(ta) == nil {
		t.Fatal("the old key made another successor")
	}
	if ok, _ := Accept(tx, ta); ok {
		t.Fatal("a second succession was accepted")
	}
	if laptop.Verify(ta) == nil || device("more", oc0, k0).Verify(ta) == nil {
		t.Fatal("the old key still counts")
	}
	if err := pc.Verify(ta); err != nil {
		t.Fatal("the kept device:", err)
	}
	if ok, err := Accept(x2, ta); !ok || err != nil {
		t.Fatal(ok, err)
	}
	if err := device("new", oc2, k2).Verify(ta); err != nil {
		t.Fatal(err)
	}

	// Outside a private network self-rooting means nothing.
	ak := key()
	other, _ := NewTrustAnchors([]string{ak.PublicKeyHex()})
	if oc2.Verify(other) == nil {
		t.Fatal("a private certificate counts elsewhere")
	}
	sh, _ := NewTrustAnchors([]string{k0.PublicKeyHex()})
	if oc2.Verify(sh) == nil {
		t.Fatal("self-succession counts in a network that isn't private")
	}
}
