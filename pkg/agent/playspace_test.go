package agent

import (
	"bytes"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"testing"
)

// A player's space is a hard limit: it fills up, grows, shrinks when what's
// in it fits, takes along what a plain folder held, and all players
// together stay within the cap. Needs root and e2fsprogs (run it in a
// privileged container: testnet/run-playspace.sh).
func TestPlaySpace(t *testing.T) {
	sp := &PlaySpaces{StateDir: t.TempDir()}
	if !sp.Limited() {
		t.Skip("needs root and e2fsprogs")
	}
	root := t.TempDir()
	folder := filepath.Join(root, "guest1")
	os.Mkdir(folder, 0o700)
	os.WriteFile(filepath.Join(folder, "save.dat"), []byte("level 9"), 0o600) // from before spaces
	t.Cleanup(func() { exec.Command("umount", folder).Run() })

	if err := sp.Ensure("guest1", folder, 1, 0); err != nil {
		t.Fatal(err)
	}
	if !mounted(folder) {
		t.Fatal("the space isn't mounted")
	}
	var fst, lst syscall.Stat_t
	syscall.Stat(folder, &fst)
	if syscall.Stat(filepath.Join(folder, "lost+found"), &lst) == nil && lst.Uid != fst.Uid {
		t.Fatal("lost+found isn't the player's: the sandbox can't hand the space over")
	}
	if b, _ := os.ReadFile(filepath.Join(folder, "save.dat")); string(b) != "level 9" {
		t.Fatal("what the plain folder held didn't move into the space")
	}
	if _, err := os.Stat(folder + ".before-space"); err == nil {
		t.Fatal("the old folder was left behind")
	}
	used, total, ok := sp.Usage(folder)
	if !ok || total < 900<<20 || total > 1<<30 || used <= 0 {
		t.Fatalf("usage: %d of %d (%v)", used, total, ok)
	}
	// The limit holds: 1.2 GB doesn't go into 1 GB.
	f, _ := os.Create(filepath.Join(folder, "game.pak"))
	chunk := bytes.Repeat([]byte{7}, 8<<20)
	var err error
	for i := 0; i < 150 && err == nil; i++ {
		_, err = f.Write(chunk)
	}
	f.Close()
	if !errors.Is(err, syscall.ENOSPC) {
		t.Fatalf("filled past the limit: %v", err)
	}
	os.Remove(filepath.Join(folder, "game.pak"))

	// Grows while in use.
	if err := sp.Ensure("guest1", folder, 2, 0); err != nil {
		t.Fatal(err)
	}
	if _, total, _ := sp.Usage(folder); total < 1800<<20 {
		t.Fatalf("didn't grow: %d", total)
	}
	// Shrinks at the next start, when it fits.
	exec.Command("umount", folder).Run()
	if err := sp.Ensure("guest1", folder, 1, 0); err != nil {
		t.Fatal(err)
	}
	if _, total, _ := sp.Usage(folder); total > 1<<30 {
		t.Fatalf("didn't shrink: %d", total)
	}
	if b, _ := os.ReadFile(filepath.Join(folder, "save.dat")); string(b) != "level 9" {
		t.Fatal("the save got lost shrinking")
	}
	// All players together: 1 GB each, at most 1 GB for all.
	other := filepath.Join(root, "guest2")
	os.Mkdir(other, 0o700)
	t.Cleanup(func() { exec.Command("umount", other).Run() })
	if err := sp.Ensure("guest2", other, 1, 1); err == nil {
		t.Fatal("a second player got space beyond the cap")
	}
	if err := sp.Ensure("guest2", other, 1, 2); err != nil {
		t.Fatalf("within the cap: %v", err)
	}
}
