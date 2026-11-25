package cert

import (
	"testing"
	"time"
)

func TestSuccession(t *testing.T) {
	defer ResetRetired()
	anchor, _ := NewSigningIdentity()
	ta, _ := NewTrustAnchors([]string{anchor.PublicKeyHex()})
	oldKey, _ := NewSigningIdentity()
	rafe, _ := SignOwnerCert(Owner{ID: "login:rafe", Name: "rafe"}, oldKey.PublicKeyHex(), []string{"desktop"}, time.Time{}, anchor)
	dev := func(name, wg string, oc OwnerCert, k *SigningIdentity) Certificate {
		d, _ := NewSigningIdentity()
		c, err := SignDeviceCert(name, wg, d.PublicKeyHex(), []string{"desktop"}, time.Time{}, oc, k)
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	pc, phone := dev("pc", "wg-pc", rafe, oldKey), dev("phone", "wg-phone", rafe, oldKey)
	maraKey, _ := NewSigningIdentity()
	mara, _ := InviteOwnerCert("mara", maraKey.PublicKeyHex(), []string{"desktop"}, time.Time{}, rafe, oldKey)

	// The phone is lost. The pc makes a new key; the anchor certifies it.
	newKey, _ := NewSigningIdentity()
	other, _ := NewSigningIdentity()
	if _, err := SucceedOwnerCert(rafe, newKey.PublicKeyHex(), HandOver(oldKey, rafe.Owner, newKey.PublicKeyHex()), other, nil); err == nil {
		t.Fatal("someone else certified the successor")
	}
	next, err := SucceedOwnerCert(rafe, newKey.PublicKeyHex(), HandOver(oldKey, rafe.Owner, newKey.PublicKeyHex()), anchor, nil)
	if err != nil || next.Owner != "login:rafe" {
		t.Fatalf("successor: %v", err)
	}
	if _, err := SucceedOwnerCert(rafe, other.PublicKeyHex(), HandOver(other, rafe.Owner, other.PublicKeyHex()), anchor, nil); err == nil {
		t.Fatal("certified a successor the old key didn't hand over to")
	}
	s, err := NewSuccession(oldKey, newKey, next, []string{"device:wg-pc", "owner:" + mara.Owner})
	if err != nil || s.Verify(ta) != nil {
		t.Fatalf("succession: %v", err)
	}
	if !Retire(s) || !Retired(oldKey.PublicKeyHex()) {
		t.Fatal("not retired")
	}
	// What's kept still counts; the lost phone and anything new the old
	// key signs don't.
	if pc.Verify(ta) != nil || mara.Verify(ta) != nil || next.Verify(ta) != nil {
		t.Fatal("kept certs no longer verify")
	}
	if phone.Verify(ta) == nil {
		t.Fatal("the lost phone still verifies")
	}
	if dev("thief", "wg-thief", rafe, oldKey).Verify(ta) == nil {
		t.Fatal("the old key still adds devices")
	}
	evilKey, _ := NewSigningIdentity()
	if evil, _ := InviteOwnerCert("evil", evilKey.PublicKeyHex(), []string{"desktop"}, time.Time{}, rafe, oldKey); evil.Verify(ta) == nil {
		t.Fatal("the old key still invites")
	}
	// The new key works as the owner's.
	if dev("pc2", "wg-pc2", next, newKey).Verify(ta) != nil {
		t.Fatal("new key can't add devices")
	}
	// First succession wins.
	k3, _ := NewSigningIdentity()
	n3, _ := SucceedOwnerCert(rafe, k3.PublicKeyHex(), HandOver(oldKey, rafe.Owner, k3.PublicKeyHex()), anchor, nil)
	s3, _ := NewSuccession(oldKey, k3, n3, nil)
	if Retire(s3) {
		t.Fatal("a second succession won")
	}
	// Tampering: keep list widened after signing.
	bad := s
	bad.Keep = append(bad.Keep, "device:wg-phone")
	if bad.Verify(ta) == nil {
		t.Fatal("widened keep list verified")
	}
}

func TestInvitedSuccession(t *testing.T) {
	defer ResetRetired()
	anchor, _ := NewSigningIdentity()
	ta, _ := NewTrustAnchors([]string{anchor.PublicKeyHex()})
	rafeKey, _ := NewSigningIdentity()
	rafe, _ := SignOwnerCert(Owner{ID: "login:rafe", Name: "rafe"}, rafeKey.PublicKeyHex(), []string{"desktop"}, time.Time{}, anchor)
	maraKey, _ := NewSigningIdentity()
	mara, _ := InviteOwnerCert("mara", maraKey.PublicKeyHex(), []string{"desktop"}, time.Time{}, rafe, rafeKey)
	// Mara's new key: only rafe (who invited her) certifies it, same ID.
	newKey, _ := NewSigningIdentity()
	if _, err := SucceedOwnerCert(mara, newKey.PublicKeyHex(), HandOver(maraKey, mara.Owner, newKey.PublicKeyHex()), anchor, nil); err == nil {
		t.Fatal("the anchor certified an invitee's successor")
	}
	next, err := SucceedOwnerCert(mara, newKey.PublicKeyHex(), HandOver(maraKey, mara.Owner, newKey.PublicKeyHex()), rafeKey, &rafe)
	if err != nil {
		t.Fatal(err)
	}
	s, err := NewSuccession(maraKey, newKey, next, nil)
	if err != nil || s.Verify(ta) != nil || !Retire(s) {
		t.Fatalf("mara's succession: %v", err)
	}
	if err := next.Verify(ta); err != nil || next.Owner != mara.Owner {
		t.Fatalf("mara's successor: %v (%s)", err, next.Owner)
	}
	// Rafe's old key can't mint a successor for mara's ID with a key of
	// its choosing: no succession of hers names it.
	thiefKey, _ := NewSigningIdentity()
	forged := next
	forged.Key, forged.Handover = thiefKey.PublicKeyHex(), HandOver(thiefKey, mara.Owner, thiefKey.PublicKeyHex())
	if forged.Verify(ta) == nil {
		t.Fatal("a successor nobody's succession names verified")
	}
	// A stranger's key can't take her ID.
	evil := next
	evil.Succeeds = nil
	if evil.Verify(ta) == nil {
		t.Fatal("successor without its predecessor verified")
	}
}
