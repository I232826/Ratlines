package agent

import (
	"os"
	"path/filepath"
	"testing"
)

func TestFreeSubRange(t *testing.T) {
	f := filepath.Join(t.TempDir(), "subuid")
	os.WriteFile(f, []byte("rafe:100000:65536\nother:300000:65536\n"), 0o644)
	if start, has := freeSubRange(f, GuestUser); has || start != 365536 {
		t.Fatalf("got %d %v", start, has)
	}
	if _, has := freeSubRange(f, "rafe"); !has {
		t.Fatal("rafe has one")
	}
	if start, _ := freeSubRange(filepath.Join(t.TempDir(), "none"), GuestUser); start != 100000 {
		t.Fatalf("empty: %d", start)
	}
}
