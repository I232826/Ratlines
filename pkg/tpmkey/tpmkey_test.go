package tpmkey

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
)

// Needs a real TPM (run as root, or in a container given /dev/tpmrm0).
func TestDataKeyInRealTPM(t *testing.T) {
	if !Available() {
		t.Skip("no usable TPM here")
	}
	p := filepath.Join(t.TempDir(), "tpm.key")
	k1, err := DataKey(p)
	if err != nil {
		t.Fatal(err)
	}
	k2, err := DataKey(p)
	if err != nil || !bytes.Equal(k1, k2) {
		t.Fatalf("unsealed a different key: %v", err)
	}
	blob, _ := os.ReadFile(p)
	if bytes.Contains(blob, k1) {
		t.Fatal("the key is on disk in the clear")
	}
	blob[len(blob)-5] ^= 1
	os.WriteFile(p, blob, 0o600)
	if _, err := DataKey(p); err == nil {
		t.Fatal("a tampered blob unsealed")
	}
}
