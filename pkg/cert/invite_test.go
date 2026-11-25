package cert

import (
	"testing"
	"time"
)

func TestInvitedOwners(t *testing.T) {
	anchor, _ := NewSigningIdentity()
	ta, _ := NewTrustAnchors([]string{anchor.PublicKeyHex()})
	rafeKey, _ := NewSigningIdentity()
	rafe, err := SignOwnerCert(Owner{ID: "login:rafe", Name: "rafe"}, rafeKey.PublicKeyHex(), []string{"desktop", "mobile"}, time.Time{}, anchor)
	if err != nil {
		t.Fatal(err)
	}
	// Mara made her key on her own device; rafe certifies its public half.
	maraKey, _ := NewSigningIdentity()
	if _, err := InviteOwnerCert("mara", maraKey.PublicKeyHex(), []string{"server"}, time.Time{}, rafe, rafeKey); err == nil {
		t.Fatal("gave a role rafe doesn't have")
	}
	mara, err := InviteOwnerCert("mara", maraKey.PublicKeyHex(), []string{"desktop"}, time.Time{}, rafe, rafeKey)
	if err != nil {
		t.Fatal(err)
	}
	if err := mara.Verify(ta); err != nil {
		t.Fatalf("mara: %v", err)
	}
	if mara.Owner != UserOwnerID(maraKey) || mara.Root() != anchor.PublicKeyHex() {
		t.Fatalf("mara's ID %s, root %s", mara.Owner, mara.Root())
	}
	// Her devices carry the chain anchor → rafe → mara → device.
	dev, _ := NewSigningIdentity()
	c, err := SignDeviceCert("mara-pc", "wgkey", dev.PublicKeyHex(), []string{"desktop"}, time.Time{}, mara, maraKey)
	if err != nil {
		t.Fatal(err)
	}
	if err := c.Verify(ta); err != nil || c.Anchor() != anchor.PublicKeyHex() {
		t.Fatalf("mara's device: %v (anchor %s)", err, c.Anchor())
	}
	// Everyone equal: mara invites too.
	bobKey, _ := NewSigningIdentity()
	bob, err := InviteOwnerCert("bob", bobKey.PublicKeyHex(), []string{"desktop"}, time.Time{}, mara, maraKey)
	if err != nil || bob.Verify(ta) != nil {
		t.Fatalf("bob: %v", err)
	}
	// Tampering anywhere breaks it.
	widened := mara
	widened.Roles = []string{"desktop", "mobile"}
	if widened.Verify(ta) == nil {
		t.Fatal("widened roles verified")
	}
	stolen := mara
	stolen.Owner = "login:rafe"
	if stolen.Verify(ta) == nil {
		t.Fatal("took rafe's ID")
	}
	forged := *mara.Via
	forged.Roles = append(forged.Roles, "server")
	m2 := mara
	m2.Via = &forged
	if m2.Verify(ta) == nil {
		t.Fatal("forged inviter verified")
	}
	// Someone outside the network can't invite: their chain leads nowhere.
	strangerAnchor, _ := NewSigningIdentity()
	sk, _ := NewSigningIdentity()
	stranger, _ := SignOwnerCert(Owner{ID: "login:x", Name: "x"}, sk.PublicKeyHex(), []string{"desktop"}, time.Time{}, strangerAnchor)
	eveKey, _ := NewSigningIdentity()
	eve, _ := InviteOwnerCert("eve", eveKey.PublicKeyHex(), []string{"desktop"}, time.Time{}, stranger, sk)
	if eve.Verify(ta) == nil {
		t.Fatal("an outsider's invite verified")
	}
	// An invite never outlives the inviter.
	short, _ := SignOwnerCert(Owner{ID: "login:s", Name: "s"}, sk.PublicKeyHex(), []string{"desktop"}, time.Now().Add(time.Hour), anchor)
	inv, _ := InviteOwnerCert("t", eveKey.PublicKeyHex(), []string{"desktop"}, time.Time{}, short, sk)
	if inv.ExpiresAt == 0 || inv.ExpiresAt > short.ExpiresAt || inv.Verify(ta) != nil {
		t.Fatalf("expiry %d vs %d", inv.ExpiresAt, short.ExpiresAt)
	}
}
