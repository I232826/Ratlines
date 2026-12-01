package agent

import (
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

// A space that needed repairs (e2fsck exits 1: "fixed") is fine to use.
func TestFsckFixedIsFine(t *testing.T) {
	for _, tool := range []string{"mkfs.ext4", "e2fsck", "debugfs"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Skip("needs e2fsprogs")
		}
	}
	img := filepath.Join(t.TempDir(), "s.img")
	os.WriteFile(img, nil, 0o600)
	os.Truncate(img, 64<<20)
	if out, err := exec.Command("mkfs.ext4", "-q", "-F", img).CombinedOutput(); err != nil {
		t.Fatal(string(out))
	}
	// Wrong free-block count and not cleanly unmounted: e2fsck fixes it.
	exec.Command("debugfs", "-w", "-R", "set_super_value free_blocks_count 1", img).Run()
	exec.Command("debugfs", "-w", "-R", "set_super_value state 0", img).Run()
	if err := fsck(img); err != nil {
		t.Fatalf("a repaired space counted as broken: %v", err)
	}
	if err := fsck(filepath.Join(t.TempDir(), "missing.img")); err == nil {
		t.Fatal("a missing image passed")
	}
}
