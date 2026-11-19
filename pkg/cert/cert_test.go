package cert

import (
	"encoding/json"
	"os"
	"testing"
	"time"
)

func ownerKey(t *testing.T) *SigningIdentity {
	t.Helper()
	si, err := NewSigningIdentity()
	if err != nil {
		t.Fatalf("NewSigningIdentity: %v", err)
	}
	return si
}

func deviceKey(t *testing.T) *SigningIdentity {
	t.Helper()
	return ownerKey(t) // same generation, different usage
}

func issueCert(t *testing.T, owner *SigningIdentity, name, wgKey string, device *SigningIdentity, roles []string) Certificate {
	t.Helper()
	c, err := SignCertificate(name, wgKey, device.PublicKeyHex(), roles, time.Time{}, owner)
	if err != nil {
		t.Fatalf("SignCertificate: %v", err)
	}
	return c
}

func anchors(t *testing.T, owners ...*SigningIdentity) TrustAnchors {
	t.Helper()
	keys := make([]string, len(owners))
	for i, o := range owners {
		keys[i] = o.PublicKeyHex()
	}
	ta, err := NewTrustAnchors(keys)
	if err != nil {
		t.Fatalf("NewTrustAnchors: %v", err)
	}
	return ta
}

func TestSignVerifyRoundTrip(t *testing.T) {
	owner := ownerKey(t)
	dev := deviceKey(t)
	cert := issueCert(t, owner, "my-pc", "wgKeyABC", dev, []string{"desktop"})
	ta := anchors(t, owner)

	if err := cert.Verify(ta); err != nil {
		t.Fatalf("Verify: %v", err)
	}
}

func TestRejectTamperedName(t *testing.T) {
	owner := ownerKey(t)
	dev := deviceKey(t)
	cert := issueCert(t, owner, "my-pc", "wgKeyABC", dev, []string{"desktop"})
	ta := anchors(t, owner)

	cert.Name = "evil-pc"
	if err := cert.Verify(ta); err == nil {
		t.Fatal("expected verification failure after name tamper")
	}
}

func TestRejectTamperedKey(t *testing.T) {
	owner := ownerKey(t)
	dev := deviceKey(t)
	cert := issueCert(t, owner, "my-pc", "wgKeyABC", dev, []string{"desktop"})
	ta := anchors(t, owner)

	cert.PublicKey = "wgKeyEVIL"
	if err := cert.Verify(ta); err == nil {
		t.Fatal("expected verification failure after key tamper")
	}
}

func TestRejectTamperedRoles(t *testing.T) {
	owner := ownerKey(t)
	dev := deviceKey(t)
	cert := issueCert(t, owner, "my-pc", "wgKeyABC", dev, []string{"guest"})
	ta := anchors(t, owner)

	cert.Roles = []string{"owner"}
	if err := cert.Verify(ta); err == nil {
		t.Fatal("expected verification failure after role tamper")
	}
}

func TestRejectExpired(t *testing.T) {
	owner := ownerKey(t)
	dev := deviceKey(t)
	past := time.Now().Add(-1 * time.Hour)
	cert, err := SignCertificate("my-pc", "wgKeyABC", dev.PublicKeyHex(), []string{"desktop"}, past, owner)
	if err != nil {
		t.Fatalf("SignCertificate: %v", err)
	}
	ta := anchors(t, owner)

	if err := cert.Verify(ta); err == nil {
		t.Fatal("expected verification failure for expired cert")
	}
}

func TestAcceptNoExpiry(t *testing.T) {
	owner := ownerKey(t)
	dev := deviceKey(t)
	cert := issueCert(t, owner, "my-pc", "wgKeyABC", dev, []string{"desktop"})
	ta := anchors(t, owner)

	if cert.ExpiresAt != 0 {
		t.Fatal("expected no expiry")
	}
	if err := cert.Verify(ta); err != nil {
		t.Fatalf("Verify: %v", err)
	}
}

func TestRejectUnknownIssuer(t *testing.T) {
	owner := ownerKey(t)
	other := ownerKey(t) // different owner, not in anchors
	dev := deviceKey(t)
	cert := issueCert(t, other, "my-pc", "wgKeyABC", dev, []string{"desktop"})
	ta := anchors(t, owner) // only trusts `owner`, not `other`

	if err := cert.Verify(ta); err == nil {
		t.Fatal("expected verification failure for untrusted issuer")
	}
}

func TestMultipleTrustedIssuers(t *testing.T) {
	owner1 := ownerKey(t)
	owner2 := ownerKey(t)
	dev := deviceKey(t)

	cert1 := issueCert(t, owner1, "srv-a", "wgKey1", dev, []string{"server"})
	cert2 := issueCert(t, owner2, "srv-b", "wgKey2", dev, []string{"server"})

	ta := anchors(t, owner1, owner2)

	if err := cert1.Verify(ta); err != nil {
		t.Fatalf("cert signed by owner1: %v", err)
	}
	if err := cert2.Verify(ta); err != nil {
		t.Fatalf("cert signed by owner2: %v", err)
	}
}

func TestOneOwnerDiesOthersStillWork(t *testing.T) {
	owner1 := ownerKey(t)
	owner2 := ownerKey(t)
	owner3 := ownerKey(t)
	dev := deviceKey(t)

	// owner1 signs a cert
	cert := issueCert(t, owner1, "my-pc", "wgKeyABC", dev, []string{"desktop"})

	// trust anchors only include owner2 and owner3 (owner1 is "dead")
	ta := anchors(t, owner2, owner3)

	// cert from dead owner is no longer valid — correct, the device
	// needs to be re-certified by a surviving owner
	if err := cert.Verify(ta); err == nil {
		t.Fatal("cert from removed owner should not verify")
	}

	// surviving owner re-issues
	newCert := issueCert(t, owner2, "my-pc", "wgKeyABC", dev, []string{"desktop"})
	if err := newCert.Verify(ta); err != nil {
		t.Fatalf("cert from surviving owner2: %v", err)
	}
}

func TestSignedRecordRoundTrip(t *testing.T) {
	owner := ownerKey(t)
	dev := deviceKey(t)
	cert := issueCert(t, owner, "my-pc", "wgKeyABC", dev, []string{"desktop"})
	ta := anchors(t, owner)

	record := []byte(`{"name":"my-pc","public_key":"wgKeyABC","mesh_ip":"10.44.0.2"}`)
	sr, err := SignRecord(record, cert, dev)
	if err != nil {
		t.Fatalf("SignRecord: %v", err)
	}
	if err := sr.VerifyRecord(ta); err != nil {
		t.Fatalf("VerifyRecord: %v", err)
	}
}

func TestSignedRecordRejectsTamper(t *testing.T) {
	owner := ownerKey(t)
	dev := deviceKey(t)
	cert := issueCert(t, owner, "my-pc", "wgKeyABC", dev, []string{"desktop"})
	ta := anchors(t, owner)

	record := []byte(`{"name":"my-pc","public_key":"wgKeyABC","mesh_ip":"10.44.0.2"}`)
	sr, err := SignRecord(record, cert, dev)
	if err != nil {
		t.Fatalf("SignRecord: %v", err)
	}

	sr.Record = []byte(`{"name":"evil","public_key":"wgKeyEVIL","mesh_ip":"10.44.0.9"}`)
	if err := sr.VerifyRecord(ta); err == nil {
		t.Fatal("expected failure after record tamper")
	}
}

func TestSignedRecordRejectsWrongSigner(t *testing.T) {
	owner := ownerKey(t)
	dev := deviceKey(t)
	attacker := deviceKey(t)

	cert := issueCert(t, owner, "my-pc", "wgKeyABC", dev, []string{"desktop"})
	ta := anchors(t, owner)

	record := []byte(`{"name":"my-pc","public_key":"wgKeyABC"}`)
	// attacker signs the record but uses dev's cert
	sr, err := SignRecord(record, cert, attacker)
	if err != nil {
		t.Fatalf("SignRecord: %v", err)
	}
	if err := sr.VerifyRecord(ta); err == nil {
		t.Fatal("expected failure: record signed by wrong key")
	}
}

func TestSignedRecordSerializesCleanly(t *testing.T) {
	owner := ownerKey(t)
	dev := deviceKey(t)
	cert := issueCert(t, owner, "my-pc", "wgKeyABC", dev, []string{"desktop"})

	record := []byte(`{"name":"my-pc"}`)
	sr, err := SignRecord(record, cert, dev)
	if err != nil {
		t.Fatalf("SignRecord: %v", err)
	}

	data, err := json.Marshal(sr)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	var sr2 SignedRecord
	if err := json.Unmarshal(data, &sr2); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}

	ta := anchors(t, owner)
	if err := sr2.VerifyRecord(ta); err != nil {
		t.Fatalf("VerifyRecord after round-trip: %v", err)
	}
}

func TestSigningIdentityPersistence(t *testing.T) {
	dir := t.TempDir()

	first, err := LoadOrCreateSigningIdentity(dir)
	if err != nil {
		t.Fatalf("LoadOrCreateSigningIdentity: %v", err)
	}
	second, err := LoadOrCreateSigningIdentity(dir)
	if err != nil {
		t.Fatalf("reload: %v", err)
	}
	if first.PublicKeyHex() != second.PublicKeyHex() {
		t.Fatal("signing key changed across reloads")
	}
}

func TestSigningIdentityPermissions(t *testing.T) {
	dir := t.TempDir()
	si, err := LoadOrCreateSigningIdentity(dir)
	if err != nil {
		t.Fatalf("LoadOrCreateSigningIdentity: %v", err)
	}
	_ = si

	info, err := os.Stat(signingKeyPath(dir))
	if err != nil {
		t.Fatalf("stat: %v", err)
	}
	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Errorf("signing key perms = %o, want 0600", perm)
	}
}

func TestExpiresWithin(t *testing.T) {
	owner := ownerKey(t)
	dev := deviceKey(t)

	// Cert expiring in 3 days
	soon := time.Now().Add(3 * 24 * time.Hour)
	c, err := SignCertificate("pc", "wgKey", dev.PublicKeyHex(), []string{"desktop"}, soon, owner)
	if err != nil {
		t.Fatal(err)
	}
	if !c.ExpiresWithin(7 * 24 * time.Hour) {
		t.Error("cert expiring in 3 days should be within 7-day window")
	}
	if c.ExpiresWithin(1 * 24 * time.Hour) {
		t.Error("cert expiring in 3 days should NOT be within 1-day window")
	}
	if c.Expired() {
		t.Error("cert expiring in 3 days should not be expired yet")
	}

	// No expiry
	noExp := issueCert(t, owner, "srv", "wgKey2", dev, []string{"server"})
	if noExp.ExpiresWithin(9999 * time.Hour) {
		t.Error("no-expiry cert should never report expiring within any window")
	}
}

func TestRenewCertificate(t *testing.T) {
	owner1 := ownerKey(t)
	owner2 := ownerKey(t)
	dev := deviceKey(t)

	old, _ := SignCertificate("pc", "wgKey", dev.PublicKeyHex(), []string{"desktop"},
		time.Now().Add(1*time.Hour), owner1)

	newExpiry := time.Now().Add(365 * 24 * time.Hour)
	renewed, err := RenewCertificate(old, newExpiry, owner2)
	if err != nil {
		t.Fatal(err)
	}
	if renewed.Name != old.Name || renewed.PublicKey != old.PublicKey {
		t.Error("renewed cert should preserve name and key")
	}
	if renewed.Issuer != owner2.PublicKeyHex() {
		t.Error("renewed cert should be signed by the new owner")
	}

	ta, _ := NewTrustAnchors([]string{owner2.PublicKeyHex()})
	if err := renewed.Verify(ta); err != nil {
		t.Fatalf("renewed cert should verify: %v", err)
	}
}

func TestSignCertificateRequiresFields(t *testing.T) {
	owner := ownerKey(t)
	dev := deviceKey(t)

	if _, err := SignCertificate("", "wgKey", dev.PublicKeyHex(), []string{"server"}, time.Time{}, owner); err == nil {
		t.Error("expected error for empty name")
	}
	if _, err := SignCertificate("srv", "", dev.PublicKeyHex(), []string{"server"}, time.Time{}, owner); err == nil {
		t.Error("expected error for empty public key")
	}
	if _, err := SignCertificate("srv", "wgKey", dev.PublicKeyHex(), nil, time.Time{}, owner); err == nil {
		t.Error("expected error for empty roles")
	}
}

func TestOwnerInCertificates(t *testing.T) {
	owner, _ := NewSigningIdentity()
	ta, _ := NewTrustAnchors([]string{owner.PublicKeyHex()})
	dev, _ := NewSigningIdentity()
	user, _ := NewSigningIdentity()
	o := Owner{ID: UserOwnerID(user), Name: "burrowfox"}
	c, err := SignOwnedCertificate("laptop", "wgkey", dev.PublicKeyHex(), []string{"desktop"}, time.Time{}, o, owner)
	if err != nil || c.Verify(ta) != nil {
		t.Fatalf("owned cert: %v %v", err, c.Verify(ta))
	}
	// The owner is signed: changing it breaks the certificate.
	forged := c
	forged.Owner = "user:someone-else"
	if forged.Verify(ta) == nil {
		t.Fatal("owner isn't covered by the signature")
	}
	// Renewal keeps it.
	r, _ := RenewCertificate(c, time.Now().Add(time.Hour), owner)
	if r.Owner != c.Owner || r.OwnerName != "burrowfox" || r.Verify(ta) != nil {
		t.Fatalf("renewal lost the owner: %+v", r)
	}
	// Certificates without an owner verify as before.
	plain, _ := SignCertificate("phone", "wg2", dev.PublicKeyHex(), []string{"mobile"}, time.Time{}, owner)
	if plain.Verify(ta) != nil || plain.Owner != "" {
		t.Fatal("ownerless cert")
	}
	// Numbers: stable, 9 characters, differ between people.
	if n := OwnerNumber(o.ID); len(n) != 9 || n != OwnerNumber(o.ID) || n == OwnerNumber("user:other") {
		t.Fatalf("number %q", n)
	}
	if s := o.String(); s != "burrowfox #"+OwnerNumber(o.ID) {
		t.Fatalf("string %q", s)
	}
	if a, b := LoginOwnerID([]byte("k"), "github", "1"), LoginOwnerID([]byte("k2"), "github", "1"); a == b || a != LoginOwnerID([]byte("k"), "github", "1") {
		t.Fatal("login IDs: keyed and stable")
	}
	if ValidOwnerName("ok name") != nil || ValidOwnerName("a#b") == nil || ValidOwnerName("x\ny") == nil {
		t.Fatal("name validation")
	}
}

func TestOwnerDelegation(t *testing.T) {
	anchor, _ := NewSigningIdentity()
	ownerKey, _ := NewSigningIdentity()
	device, _ := NewSigningIdentity()
	ta, _ := NewTrustAnchors([]string{anchor.PublicKeyHex()})
	owner := Owner{ID: "login:abc", Name: "rafe"}
	oc, err := SignOwnerCert(owner, ownerKey.PublicKeyHex(), []string{"desktop", "mobile"}, time.Time{}, anchor)
	if err != nil {
		t.Fatal(err)
	}
	c, err := SignDeviceCert("phone", "wgkey=", device.PublicKeyHex(), []string{"mobile"}, time.Time{}, oc, ownerKey)
	if err != nil {
		t.Fatal(err)
	}
	if err := c.Verify(ta); err != nil {
		t.Fatalf("chain should verify: %v", err)
	}
	if c.Owner != owner.ID || c.OwnerName != "rafe" {
		t.Fatalf("owner not carried: %+v", c)
	}
	// The owner can't give roles beyond its certificate.
	if _, err := SignDeviceCert("srv", "wgkey=", device.PublicKeyHex(), []string{"server"}, time.Time{}, oc, ownerKey); err == nil {
		t.Fatal("signed a role the owner may not give")
	}
	// Forgeries fail: a widened role, another owner, a delegation from a
	// non-anchor, a key that isn't the owner's.
	bad := c
	bad.Roles = []string{"mobile", "admin"}
	if bad.Verify(ta) == nil {
		t.Fatal("tampered roles verified")
	}
	bad = c
	bad.Owner = "login:someone-else"
	if bad.Verify(ta) == nil {
		t.Fatal("tampered owner verified")
	}
	stranger, _ := NewSigningIdentity()
	foreign, _ := SignOwnerCert(owner, ownerKey.PublicKeyHex(), []string{"mobile"}, time.Time{}, stranger)
	if fc, err := SignDeviceCert("x", "wgkey=", device.PublicKeyHex(), []string{"mobile"}, time.Time{}, foreign, ownerKey); err == nil && fc.Verify(ta) == nil {
		t.Fatal("a delegation from a non-anchor verified")
	}
	if _, err := SignDeviceCert("x", "wgkey=", device.PublicKeyHex(), []string{"mobile"}, time.Time{}, oc, stranger); err == nil {
		t.Fatal("signed with a key that isn't the owner's")
	}
	// Old-style certificates (anchor-issued) still verify.
	old, _ := SignCertificate("laptop", "wgkey=", device.PublicKeyHex(), []string{"desktop"}, time.Time{}, anchor)
	if err := old.Verify(ta); err != nil {
		t.Fatalf("anchor-issued certificate: %v", err)
	}
}
