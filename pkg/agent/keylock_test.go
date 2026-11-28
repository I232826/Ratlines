package agent

import (
	"errors"
	"testing"
	"time"

	"github.com/I232826/Ratlines/pkg/cert"
)

// The owner key on a mobile device signs only while unlocked; the
// device's housekeeping reads it anyway.
func TestKeyLock(t *testing.T) {
	dir := t.TempDir()
	anchor, _ := cert.NewSigningIdentity()
	key, err := cert.NewOwnerKey(dir)
	if err != nil {
		t.Fatal(err)
	}
	oc, _ := cert.SignOwnerCert(cert.Owner{ID: "login:rafe", Name: "rafe"}, key.PublicKeyHex(), []string{"member"}, time.Time{}, anchor)
	cert.SaveOwnerCert(dir, oc)

	l := &KeyLock{Window: 50 * time.Millisecond}
	cert.SetOwnerKeyGate(l.Gate)
	defer cert.SetOwnerKeyGate(nil)

	if _, err := cert.LoadOwnerIdentity(dir); !errors.Is(err, cert.ErrOwnerKeyLocked) {
		t.Fatalf("locked key handed out: %v", err)
	}
	if _, err := cert.LoadOwnerIdentityUnlocked(dir); err != nil {
		t.Fatalf("housekeeping can't read it: %v", err)
	}
	l.Open()
	if _, err := cert.LoadOwnerIdentity(dir); err != nil {
		t.Fatalf("unlocked key refused: %v", err)
	}
	time.Sleep(80 * time.Millisecond)
	if _, err := cert.LoadOwnerIdentity(dir); !errors.Is(err, cert.ErrOwnerKeyLocked) {
		t.Fatalf("still open after the window: %v", err)
	}
	l.Open()
	l.Close()
	if l.Gate() == nil {
		t.Fatal("open after Close")
	}
}
