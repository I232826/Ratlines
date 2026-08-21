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
