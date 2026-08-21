package identity

import (
	"os"
	"path/filepath"
	"testing"
)

func TestNewGeneratesDistinctKeypairs(t *testing.T) {
	a, err := New()
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	b, err := New()
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if a.PrivateKey == b.PrivateKey {
		t.Fatal("two calls to New produced the same private key")
	}
	if a.PublicKey != a.PrivateKey.PublicKey() {
		t.Fatal("PublicKey does not match PrivateKey.PublicKey()")
	}
}

func TestSaveLoadRoundTrip(t *testing.T) {
	dir := t.TempDir()

	original, err := New()
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if err := original.Save(dir); err != nil {
		t.Fatalf("Save: %v", err)
	}

	loaded, err := Load(dir)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if loaded.PrivateKey != original.PrivateKey {
		t.Fatal("loaded private key does not match saved private key")
	}
	if loaded.PublicKey != original.PublicKey {
		t.Fatal("loaded public key does not match saved public key")
	}
}

func TestLoadOrCreateCreatesThenReuses(t *testing.T) {
	dir := t.TempDir()

	first, err := LoadOrCreate(dir)
	if err != nil {
		t.Fatalf("LoadOrCreate (create): %v", err)
	}

	second, err := LoadOrCreate(dir)
	if err != nil {
		t.Fatalf("LoadOrCreate (reuse): %v", err)
	}

	if first.PrivateKey != second.PrivateKey {
		t.Fatal("LoadOrCreate generated a new identity instead of reusing the saved one")
	}
}

func TestLoadMissingReturnsNotExist(t *testing.T) {
	dir := t.TempDir()
	if _, err := Load(dir); err == nil {
		t.Fatal("expected error loading from empty dir, got nil")
	}
}

func TestSaveWritesOwnerOnlyPrivateKeyFile(t *testing.T) {
	dir := t.TempDir()
	id, err := New()
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if err := id.Save(dir); err != nil {
		t.Fatalf("Save: %v", err)
	}

	info, err := os.Stat(filepath.Join(dir, "private.key"))
	if err != nil {
		t.Fatalf("stat private key: %v", err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("private key file mode = %o, want 0600", info.Mode().Perm())
	}
}
