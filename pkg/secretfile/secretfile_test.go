package secretfile

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestSealing(t *testing.T) {
	defer SetKey(nil)
	dir := t.TempDir()
	plain := filepath.Join(dir, "private.key")
	os.WriteFile(plain, []byte("SECRET"), 0o600)

	// No key: plain in, plain out.
	if b, err := Read(plain); err != nil || string(b) != "SECRET" {
		t.Fatal(b, err)
	}
	k := bytes.Repeat([]byte{7}, 32)
	if err := SetKey(k[:5]); err == nil {
		t.Fatal("short key accepted")
	}
	SetKey(k)
	// A plain file is sealed when first read.
	if b, err := Read(plain); err != nil || string(b) != "SECRET" {
		t.Fatal(b, err)
	}
	raw, _ := os.ReadFile(plain)
	if !IsSealed(raw) || bytes.Contains(raw, []byte("SECRET")) {
		t.Fatalf("not sealed on disk: %q", raw)
	}
	if fi, _ := os.Stat(plain); fi.Mode().Perm() != 0o600 {
		t.Fatal(fi.Mode())
	}
	// Written sealed; read back.
	other := filepath.Join(dir, "signing.key")
	Write(other, []byte("SEED"), 0o600)
	if b, err := Read(other); err != nil || string(b) != "SEED" {
		t.Fatal(b, err)
	}
	// Bound to its name: renamed, it doesn't open.
	os.Rename(other, filepath.Join(dir, "private2.key"))
	if _, err := Read(filepath.Join(dir, "private2.key")); !errors.Is(err, ErrSealed) {
		t.Fatalf("moved file opened: %v", err)
	}
	// Wrong key or no key: refused.
	SetKey(bytes.Repeat([]byte{8}, 32))
	if _, err := Read(plain); !errors.Is(err, ErrSealed) {
		t.Fatalf("wrong key: %v", err)
	}
	SetKey(nil)
	if _, err := Read(plain); !errors.Is(err, ErrSealed) {
		t.Fatalf("no key: %v", err)
	}
}
