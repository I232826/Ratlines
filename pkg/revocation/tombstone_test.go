package revocation

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/I232826/Ratlines/pkg/cert"
)

func ownerKey(t *testing.T) *cert.SigningIdentity {
	t.Helper()
	si, err := cert.NewSigningIdentity()
	if err != nil {
		t.Fatalf("NewSigningIdentity: %v", err)
	}
	return si
}

func anchors(t *testing.T, owners ...*cert.SigningIdentity) cert.TrustAnchors {
	t.Helper()
	keys := make([]string, len(owners))
	for i, o := range owners {
		keys[i] = o.PublicKeyHex()
	}
	ta, err := cert.NewTrustAnchors(keys)
	if err != nil {
		t.Fatalf("NewTrustAnchors: %v", err)
	}
	return ta
}

func TestSignVerifyTombstone(t *testing.T) {
	owner := ownerKey(t)
	ta := anchors(t, owner)

	ts, err := SignTombstone("keyVICTIM", "stolen device", owner)
	if err != nil {
		t.Fatalf("SignTombstone: %v", err)
	}
	if err := ts.Verify(ta, nil); err != nil {
		t.Fatalf("Verify: %v", err)
	}
}

func TestTombstoneRejectsTamper(t *testing.T) {
	owner := ownerKey(t)
	ta := anchors(t, owner)

	ts, _ := SignTombstone("keyVICTIM", "stolen", owner)
	ts.RevokedKey = "keyOTHER"
	if err := ts.Verify(ta, nil); err == nil {
		t.Fatal("expected failure after tampering revoked_key")
	}
}

func TestTombstoneRejectsUnauthorizedIssuer(t *testing.T) {
	owner := ownerKey(t)
	rando := ownerKey(t)
	ta := anchors(t, owner)

	ts, _ := SignTombstone("keyVICTIM", "", rando)
	if err := ts.Verify(ta, nil); err == nil {
		t.Fatal("expected failure for unauthorized issuer")
	}
}

func TestTombstoneAcceptsRevokerRole(t *testing.T) {
	owner := ownerKey(t)
	revoker := ownerKey(t) // not an owner, but has CapRevoke
	ta := anchors(t, owner)

	ts, _ := SignTombstone("keyVICTIM", "", revoker)
	if err := ts.Verify(ta, []string{revoker.PublicKeyHex()}); err != nil {
		t.Fatalf("device with revoke cap should be accepted: %v", err)
	}
}

func TestStoreTracksRevocations(t *testing.T) {
	owner := ownerKey(t)
	s := NewStore()

	ts, _ := SignTombstone("key1", "", owner)
	if !s.Add(ts) {
		t.Error("first add should return true")
	}
	if s.Add(ts) {
		t.Error("duplicate add should return false")
	}
	if !s.IsRevoked("key1") {
		t.Error("key1 should be revoked")
	}
	if s.IsRevoked("key2") {
		t.Error("key2 should not be revoked")
	}

	all := s.All()
	if len(all) != 1 {
		t.Errorf("expected 1 tombstone, got %d", len(all))
	}
}

func selfRevocationFixture(t *testing.T) (cert.TrustAnchors, cert.Certificate, *cert.SigningIdentity) {
	t.Helper()
	owner, _ := cert.NewSigningIdentity()
	anchors, _ := cert.NewTrustAnchors([]string{owner.PublicKeyHex()})
	dev, _ := cert.NewSigningIdentity()
	c, err := cert.SignCertificate("phone", "wgPHONE", dev.PublicKeyHex(), []string{"mobile"}, time.Time{}, owner)
	if err != nil {
		t.Fatal(err)
	}
	return anchors, c, dev
}

func TestSelfRevocation(t *testing.T) {
	anchors, c, dev := selfRevocationFixture(t)

	ts, err := SignSelfRevocation(c, "panic", dev)
	if err != nil {
		t.Fatal(err)
	}
	if err := ts.Verify(anchors, nil); err != nil {
		t.Errorf("a device revoking itself was rejected: %v", err)
	}

	// The cert must match the revoked key.
	other := ts
	other.RevokedKey = "wgSOMEONEELSE"
	if err := other.Verify(anchors, nil); err == nil {
		t.Error("a device revoked someone else using its own cert")
	}

	// It may quarantine itself (autopanic)…
	q, err := SignSelf(KindQuarantine, c, "autopanic", dev)
	if err != nil {
		t.Fatal(err)
	}
	if err := q.Verify(anchors, nil); err != nil {
		t.Errorf("self-quarantine rejected: %v", err)
	}
	// …but never restore itself, however the tombstone is made.
	if _, err := SignSelf(KindRestore, c, "", dev); err == nil {
		t.Error("SignSelf made a self-restore")
	}
	r, _ := Sign(KindRestore, c.PublicKey, "", dev)
	r.Cert = &c
	if err := r.Verify(anchors, nil); err == nil {
		t.Error("a device restored itself with a self cert")
	}

	// A cert from an untrusted owner doesn't count.
	rogueAnchors, _, _ := selfRevocationFixture(t)
	if err := ts.Verify(rogueAnchors, nil); err == nil {
		t.Error("self-revocation verified under unrelated trust anchors")
	}
}

func TestQuarantineNewestWinsInAnyOrder(t *testing.T) {
	signer, _ := cert.NewSigningIdentity()
	q, _ := Sign(KindQuarantine, "wgX", "silent", signer)
	time.Sleep(2 * time.Millisecond)
	r, _ := Sign(KindRestore, "wgX", "", signer)

	for _, order := range [][]Tombstone{{q, r}, {r, q}} {
		s := NewStore()
		for _, ts := range order {
			s.Add(ts)
		}
		if _, ok := s.Quarantined("wgX"); ok {
			t.Errorf("order %v: the later restore should win", []Kind{order[0].Kind, order[1].Kind})
		}
		if s.LastRestore("wgX").IsZero() {
			t.Error("restore time not recorded")
		}
		if s.IsRevoked("wgX") {
			t.Error("quarantine/restore must not count as revocation")
		}
	}
}

func TestOldTombstonesStillVerify(t *testing.T) {
	// A revocation signed before Kind existed has no kind in its payload;
	// KindRevoke is the zero value with omitempty, so it must still verify.
	owner, _ := cert.NewSigningIdentity()
	anchors, _ := cert.NewTrustAnchors([]string{owner.PublicKeyHex()})
	ts, _ := SignTombstone("wgOLD", "lost", owner)
	raw, _ := json.Marshal(ts)
	if strings.Contains(string(raw), `"kind"`) {
		t.Errorf("a plain revocation now serializes a kind field: %s", raw)
	}
	var back Tombstone
	json.Unmarshal(raw, &back)
	if err := back.Verify(anchors, nil); err != nil {
		t.Errorf("round-tripped revocation failed to verify: %v", err)
	}
}

// An owner's device cuts off another of the same owner's devices without
// revoke rights: the tombstone carries both certificates, so any node
// accepts it, even one that never saw the cut-off device. Someone else's
// device, a borrowed certificate, a forged one, or a restore don't pass.
func TestOwnDeviceCutOff(t *testing.T) {
	anchor := ownerKey(t)
	ta := anchors(t, anchor)
	rafe := cert.Owner{ID: "login:rafe", Name: "rafe"}
	mara := cert.Owner{ID: "login:mara", Name: "mara"}
	dev := func(name, wg string, o cert.Owner) (cert.Certificate, *cert.SigningIdentity) {
		t.Helper()
		k := ownerKey(t)
		c, err := cert.SignOwnedCertificate(name, wg, k.PublicKeyHex(), []string{"member"}, time.Time{}, o, anchor)
		if err != nil {
			t.Fatal(err)
		}
		return c, k
	}
	desk, deskKey := dev("desk", "wgDESK", rafe)
	server, _ := dev("server", "wgSERVER", rafe)
	other, otherKey := dev("other", "wgOTHER", mara)

	ts, err := SignOwn(KindRevoke, desk, server, "wiped", deskKey, 1)
	if err != nil {
		t.Fatal(err)
	}
	if err := ts.Verify(ta, nil); err != nil {
		t.Fatalf("the owner's own revocation was refused: %v", err)
	}
	// It survives the trip over the wire.
	raw, _ := json.Marshal(ts)
	var back Tombstone
	json.Unmarshal(raw, &back)
	if err := back.Verify(ta, nil); err != nil {
		t.Fatalf("after the wire: %v", err)
	}
	q, _ := SignOwn(KindQuarantine, desk, server, "lost", deskKey, 2)
	if err := q.Verify(ta, nil); err != nil {
		t.Fatalf("the owner's own quarantine was refused: %v", err)
	}

	// Someone else's device.
	if _, err := SignOwn(KindRevoke, other, server, "x", otherKey, 3); err == nil {
		t.Fatal("signed a cut-off of someone else's device")
	}
	forged := ts
	forged.By = &other
	if forged.Verify(ta, nil) == nil {
		t.Fatal("someone else's certificate passed as the issuer's")
	}
	// A certificate of rafe's, but the signature made with another key.
	stolen, _ := SignAt(KindRevoke, "wgSERVER", "x", otherKey, 4)
	stolen.By, stolen.Target = &desk, &server
	if stolen.Verify(ta, nil) == nil {
		t.Fatal("a borrowed certificate passed")
	}
	// A target certificate the anchors never signed.
	fake := server
	fake.Owner = "login:rafe"
	fake.PublicKey = "wgVICTIM"
	victim, _ := SignAt(KindRevoke, "wgVICTIM", "x", deskKey, 5)
	victim.By, victim.Target = &desk, &fake
	if victim.Verify(ta, nil) == nil {
		t.Fatal("a forged target certificate passed")
	}
	// The target certificate must be the revoked key's.
	wrong, _ := SignAt(KindRevoke, "wgOTHER", "x", deskKey, 6)
	wrong.By, wrong.Target = &desk, &server
	if wrong.Verify(ta, nil) == nil {
		t.Fatal("revoked a key the target certificate isn't for")
	}
	// Restoring still takes revoke rights.
	if _, err := SignOwn(KindRestore, desk, server, "x", deskKey, 7); err == nil {
		t.Fatal("an owner restore was signed")
	}
	r, _ := SignAt(KindRestore, "wgSERVER", "x", deskKey, 8)
	r.By, r.Target = &desk, &server
	if r.Verify(ta, nil) == nil {
		t.Fatal("an owner restore passed")
	}
}
