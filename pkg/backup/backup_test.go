package backup

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestGF(t *testing.T) {
	for a := 1; a < 256; a++ {
		if gfMul(byte(a), gfInv(byte(a))) != 1 {
			t.Fatalf("inverse of %d is wrong", a)
		}
	}
	// Known AES product: 0x57 * 0x83 = 0xc1.
	if gfMul(0x57, 0x83) != 0xc1 {
		t.Fatal("gfMul(0x57, 0x83) != 0xc1")
	}
}

func TestShamirAnyK(t *testing.T) {
	secret := []byte("the owner's signing key, nothing less")
	shares, err := split(secret, 3, 5)
	if err != nil {
		t.Fatal(err)
	}
	eachSubset(5, 3, func(idx []int) bool {
		xs, ys := []byte{}, [][]byte{}
		for _, i := range idx {
			xs, ys = append(xs, byte(i+1)), append(ys, shares[i])
		}
		got, err := combine(xs, ys)
		if err != nil || !bytes.Equal(got, secret) {
			t.Fatalf("subset %v: %q, %v", idx, got, err)
		}
		return true
	})
	// Two shares (below k) give something that isn't the secret.
	got, _ := combine([]byte{1, 2}, [][]byte{shares[0], shares[1]})
	if bytes.Equal(got, secret) {
		t.Fatal("k-1 shares recovered the secret")
	}
}

func identity(t *testing.T) string {
	dir := t.TempDir()
	for name, v := range map[string]string{
		"signing.key": "SIGNING", "private.key": "WG", "device.cert": `{"name":"laptop"}`, "chat.json": "{}",
		"agent.sock": "not identity",
	} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(v), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func pass(p string) func() ([]byte, error) { return func() ([]byte, error) { return []byte(p), nil } }

func TestPassphraseRoundTrip(t *testing.T) {
	b, err := Collect(identity(t))
	if err != nil {
		t.Fatal(err)
	}
	if b.Device != "laptop" || len(b.Files) != 4 {
		t.Fatalf("collected %q with %v", b.Device, b.Names())
	}
	if _, err := Seal(b, []byte("short")); err == nil {
		t.Fatal("short passphrase accepted")
	}
	file, err := Seal(b, []byte("correct horse battery"))
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(file, []byte("SIGNING")) {
		t.Fatal("plaintext in the sealed file")
	}
	if k, _ := Kind(file); k != "passphrase" {
		t.Fatalf("kind %q", k)
	}
	if _, err := Open([][]byte{file}, pass("wrong horse battery")); !errors.Is(err, ErrPassphrase) {
		t.Fatalf("wrong passphrase: %v", err)
	}
	got, err := Open([][]byte{file}, pass("correct horse battery"))
	if err != nil {
		t.Fatal(err)
	}
	dst := t.TempDir()
	if err := got.Restore(dst, false); err != nil {
		t.Fatal(err)
	}
	if raw, _ := os.ReadFile(filepath.Join(dst, "signing.key")); string(raw) != "SIGNING" {
		t.Fatalf("restored %q", raw)
	}
	if fi, _ := os.Stat(filepath.Join(dst, "private.key")); fi.Mode().Perm() != 0o600 {
		t.Fatalf("mode %v", fi.Mode())
	}
	if _, err := os.Stat(filepath.Join(dst, "agent.sock")); err == nil {
		t.Fatal("restored a non-identity file")
	}
	if err := got.Restore(dst, false); !errors.Is(err, ErrExists) {
		t.Fatalf("overwrote an identity: %v", err)
	}
	if err := got.Restore(dst, true); err != nil {
		t.Fatal(err)
	}
}

func TestTamperedPassphraseBackup(t *testing.T) {
	b, _ := Collect(identity(t))
	file, _ := Seal(b, []byte("correct horse battery"))
	p, _ := dearmor(file)
	p[len(p)-1] ^= 1
	if _, err := Open([][]byte{armor(nil, p)}, pass("correct horse battery")); !errors.Is(err, ErrPassphrase) {
		t.Fatalf("tampered ciphertext: %v", err)
	}
}

func TestShares(t *testing.T) {
	b, _ := Collect(identity(t))
	shares, err := Split(b, 2, 3)
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range shares {
		if bytes.Contains(s, []byte("SIGNING")) {
			t.Fatal("plaintext in a share")
		}
	}
	if !strings.Contains(string(shares[2]), "share 3 of 3") {
		t.Fatalf("headers: %s", shares[2])
	}
	none := func() ([]byte, error) { t.Fatal("asked for a passphrase"); return nil, nil }
	for _, pair := range [][2]int{{0, 1}, {0, 2}, {2, 1}} {
		got, err := Open([][]byte{shares[pair[0]], shares[pair[1]]}, none)
		if err != nil || string(got.Files["signing.key"]) != "SIGNING" {
			t.Fatalf("shares %v: %v", pair, err)
		}
	}
	if _, err := Open([][]byte{shares[1]}, none); err == nil || !strings.Contains(err.Error(), "need 2") {
		t.Fatalf("one share: %v", err)
	}
	if _, err := Open([][]byte{shares[1], shares[1]}, none); err == nil {
		t.Fatal("the same share twice counted as two")
	}
	other, _ := Split(b, 2, 3)
	if _, err := Open([][]byte{shares[0], other[1]}, none); err == nil || !strings.Contains(err.Error(), "different backups") {
		t.Fatalf("mixed sets: %v", err)
	}

	// A damaged share: with only k, it's caught; with a spare, recovered anyway.
	p, _ := dearmor(shares[0])
	p[len(p)-3] ^= 0x40
	bad := armor(nil, p)
	if _, err := Open([][]byte{bad, shares[1]}, none); err == nil || !strings.Contains(err.Error(), "don't fit") {
		t.Fatalf("damaged share: %v", err)
	}
	if got, err := Open([][]byte{bad, shares[1], shares[2]}, none); err != nil || string(got.Files["private.key"]) != "WG" {
		t.Fatalf("damaged share with a spare: %v", err)
	}
}

func TestRestoreRejectsStrangeNames(t *testing.T) {
	b := &Bundle{Version: 1, Files: map[string][]byte{"../../etc/passwd": []byte("x")}}
	if err := b.Restore(t.TempDir(), true); err == nil {
		t.Fatal("restored a path outside the identity files")
	}
}
