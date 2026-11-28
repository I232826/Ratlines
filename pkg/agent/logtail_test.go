package agent

import (
	"os"
	"path/filepath"
	"testing"
)

// A session's log, as the player gets it: the last lines, without the
// colour codes gamescope prints.
func TestLogTail(t *testing.T) {
	p := filepath.Join(t.TempDir(), "play.log")
	os.WriteFile(p, []byte("one\n[gamescope] \x1b[0;34mInfo\x1b[0m  \x1b[0;37mlaunch:\x1b[0m Primary child shut down!\nlast\n"), 0o600)
	got := logTail(p, 2)
	if got != "[gamescope] Info  launch: Primary child shut down!\nlast" {
		t.Fatalf("tail: %q", got)
	}
	if logTail(filepath.Join(t.TempDir(), "none"), 3) != "" {
		t.Fatal("a missing log gave something")
	}
}
