package agent

import (
	"context"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func script(t *testing.T, path, body string) {
	t.Helper()
	if err := os.WriteFile(path, []byte("#!/bin/sh\n"+body+"\n"), 0o755); err != nil {
		t.Fatal(err)
	}
}

func content(p string) string { b, _ := os.ReadFile(p); return string(b) }

// A new agent must run here, and be the one it's said to be, before it
// replaces anything.
func TestInstallChecksFirst(t *testing.T) {
	dir := t.TempDir()
	exe, tmp := filepath.Join(dir, "agent"), filepath.Join(dir, "agent.new")
	m := &Machine{Dir: t.TempDir(), Logger: slog.New(slog.DiscardHandler)}
	script(t, exe, "echo ratlines 0.1.3")
	old := content(exe)
	for _, body := range []string{"exit 1", "echo ratlines 0.1.9"} {
		script(t, tmp, body)
		if err := m.install(context.Background(), tmp, exe, "ratlines 0.1.4"); err == nil || content(exe) != old {
			t.Fatalf("%q was installed: %v", body, err)
		}
		if _, err := os.Stat(trialPath(m.Dir)); err == nil {
			t.Fatal("a trial of nothing")
		}
	}
	script(t, tmp, "echo ratlines 0.1.4")
	if err := m.install(context.Background(), tmp, exe, "ratlines 0.1.4"); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(content(exe), "0.1.4") || content(exe+".previous") != old {
		t.Fatal("not in place, or the one before isn't kept")
	}
}

// One that doesn't stay up goes back to the one before; one that does
// stays for good.
func TestUpdateThatDoesntStayUp(t *testing.T) {
	log := slog.New(slog.DiscardHandler)
	dir := t.TempDir()
	exe, tmp := filepath.Join(dir, "agent"), filepath.Join(dir, "agent.new")
	m := &Machine{Dir: t.TempDir(), Logger: log}
	put := func() {
		script(t, exe, "echo old")
		script(t, tmp, "echo new")
		if err := m.install(context.Background(), tmp, exe, "new"); err != nil {
			t.Fatal(err)
		}
	}
	put()
	for i := range updateTries {
		if TryUpdate(m.Dir, log) {
			t.Fatalf("given up at start %d", i+1)
		}
	}
	if !TryUpdate(m.Dir, log) || !strings.Contains(content(exe), "old") {
		t.Fatal("it didn't go back")
	}
	if TryUpdate(m.Dir, log) {
		t.Fatal("it went back twice")
	}

	defer func(d time.Duration) { updateProof = d }(updateProof)
	updateProof = 30 * time.Millisecond
	put()
	TryUpdate(m.Dir, log)
	ProveUpdate(context.Background(), m.Dir, func() time.Time { return time.Now().Add(-time.Hour) }, log)
	if _, err := os.Stat(trialPath(m.Dir)); err != nil {
		t.Fatal("a stuck agent proved itself")
	}
	ProveUpdate(context.Background(), m.Dir, time.Now, log)
	for range 2 * updateTries {
		if TryUpdate(m.Dir, log) {
			t.Fatal("a proven one went back")
		}
	}
	if !strings.Contains(content(exe), "new") {
		t.Fatal("the new one is gone")
	}
}

// Servers are updated from the owner's stationary machines: the updater is
// among what they may ask; what only the machine's own app takes isn't.
func TestUpdateIsManageable(t *testing.T) {
	for what, want := range map[string]bool{"GET /update": true, "POST /update": true, "GET /update/archive": false, "PUT /update": false} {
		method, path, _ := strings.Cut(what, " ")
		if manageable(method, path) != want {
			t.Errorf("%s: %v", what, !want)
		}
	}
}
