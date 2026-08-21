package revocation

import (
	"testing"

	"ratlines/pkg/cert"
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
