package agent

import (
	"context"
	"log/slog"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// A wipe is noted; once the machine is added again (a certificate), the
// note goes and the agent runs.
func TestWipedState(t *testing.T) {
	dir := t.TempDir()
	if _, ok := WipedState(dir); ok {
		t.Fatal("wiped from nothing")
	}
	MarkWiped(dir, "autopanic")
	w, ok := WipedState(dir)
	if !ok || w.Reason != "autopanic" || w.At.IsZero() {
		t.Fatalf("wipe not noted: %+v %v", w, ok)
	}
	os.WriteFile(filepath.Join(dir, "device.cert"), []byte("{}"), 0o600)
	if _, ok := WipedState(dir); ok {
		t.Fatal("still wiped after being added again")
	}
	if _, err := os.Stat(filepath.Join(dir, "wiped.json")); err == nil {
		t.Fatal("the note stayed")
	}
}

// A loop that stops coming round ends the agent; one that keeps going
// doesn't.
func TestWatchStall(t *testing.T) {
	log := slog.New(slog.DiscardHandler)
	ctx, cancel := context.WithTimeout(context.Background(), 400*time.Millisecond)
	defer cancel()
	ended := false
	WatchStall(ctx, func() time.Time { return time.Now() }, 100*time.Millisecond, log, func() { ended = true })
	if ended {
		t.Fatal("ended a loop that keeps going")
	}
	stuck := time.Now()
	done := make(chan struct{})
	go WatchStall(context.Background(), func() time.Time { return stuck }, 100*time.Millisecond, log, func() { close(done) })
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("a stuck loop went on")
	}
}
