package vault

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"ratlines/pkg/cert"
	"ratlines/pkg/secretfile"
)

// laptop makes a device carrying an identity certified by a network anchor.
func laptop(t *testing.T) (string, Bundle) {
	t.Helper()
	dir := t.TempDir()
	anchor, _ := cert.NewSigningIdentity()
	key, err := cert.NewOwnerKey(dir)
	if err != nil {
		t.Fatal(err)
	}
	oc, err := cert.SignOwnerCert(cert.Owner{ID: "login:rafe", Name: "rafe"}, key.PublicKeyHex(), []string{"desktop"}, time.Time{}, anchor)
	if err != nil {
		t.Fatal(err)
	}
	if err := cert.SaveOwnerCert(dir, oc); err != nil {
		t.Fatal(err)
	}
	b, err := Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	return dir, b
}

func TestPairingCarriesTheIdentity(t *testing.T) {
	_, b := laptop(t)
	phoneDir := t.TempDir()
	phone, err := LoadOrCreateSealKey(phoneDir)
	if err != nil {
		t.Fatal(err)
	}
	sealed, err := b.Seal(phone.Public())
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(sealed, []byte(b.CloudKey)) || bytes.Contains(sealed, []byte(b.OwnerKey)) {
		t.Fatal("keys visible in the sealed identity")
	}
	// Someone else's device can't open it.
	other, _ := LoadOrCreateSealKey(t.TempDir())
	if _, err := other.Open(sealed); err == nil {
		t.Fatal("another device opened it")
	}
	// A flipped byte is caught.
	bad := append([]byte{}, sealed...)
	bad[len(bad)-5] ^= 1
	if _, err := phone.Open(bad); err == nil {
		t.Fatal("tampered identity opened")
	}
	// The phone, after a restart (its seal key kept), opens and installs it.
	again, _ := LoadOrCreateSealKey(phoneDir)
	got, err := again.Open(sealed)
	if err != nil {
		t.Fatal(err)
	}
	if err := got.Install(phoneDir); err != nil {
		t.Fatal(err)
	}
	if on, _ := Load(phoneDir); on.CloudKey != b.CloudKey || on.OwnerKey != b.OwnerKey {
		t.Fatal("the phone doesn't carry the same identity")
	}
	// Another identity isn't installed over it.
	_, stranger := laptop(t)
	if err := stranger.Install(phoneDir); err == nil {
		t.Fatal("replaced the identity")
	}
}

func TestBackups(t *testing.T) {
	_, b := laptop(t)
	open, _ := b.Backup("")
	if Locked(open) {
		t.Fatal("unlocked backup says locked")
	}
	if got, err := ReadBackup(open, ""); err != nil || got.CloudKey != b.CloudKey {
		t.Fatalf("plain backup: %v", err)
	}
	locked, _ := b.Backup("correct horse battery staple")
	if !Locked(locked) || bytes.Contains(locked, []byte(b.CloudKey)) {
		t.Fatal("locked backup shows its keys")
	}
	if _, err := ReadBackup(locked, "wrong"); !errors.Is(err, ErrPassphrase) {
		t.Fatalf("wrong passphrase: %v", err)
	}
	got, err := ReadBackup(locked, "correct horse battery staple")
	if err != nil || got.OwnerKey != b.OwnerKey {
		t.Fatalf("locked backup: %v", err)
	}
	// Restoring onto an empty device.
	fresh := t.TempDir()
	if err := got.Install(fresh); err != nil {
		t.Fatal(err)
	}
	if _, err := cert.LoadOwnerIdentity(fresh); err != nil {
		t.Fatal(err)
	}
}

func TestOldCloudKeyIsKept(t *testing.T) {
	dir, _ := laptop(t)
	os.Remove(filepath.Join(dir, cloudKeyFile))
	old := bytes.Repeat([]byte{7}, 32)
	secretfile.Write(filepath.Join(dir, oldZKKey), old, 0o600)
	k, err := CloudKey(dir)
	if err != nil || !bytes.Equal(k[:], old) {
		t.Fatalf("the private cloud's old key wasn't kept: %v", err)
	}
	// A device without the identity has no cloud key.
	if _, err := CloudKey(t.TempDir()); !errors.Is(err, cert.ErrNotOwner) {
		t.Fatalf("no identity: %v", err)
	}
}
