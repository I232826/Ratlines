package agent

import (
	"context"
	"encoding/json"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

// Keeping the agent running: whatever stops it (a crash, an exit, a loop
// that got stuck), the service manager starts it again, and never gives
// up. The one exit that stays down is a wipe: without its keys the agent
// has nothing to run, and says so once instead of starting over and over.

// ExitWiped is the agent's exit status after a wipe (EX_CONFIG): the
// service doesn't restart on it.
const ExitWiped = 78

// KeepRunningUnit is what the agent's systemd unit needs (also written
// as a drop-in onto units installed before it).
const KeepRunningUnit = `[Unit]
StartLimitIntervalSec=0

[Service]
Restart=always
RestartSec=5
RestartPreventExitStatus=78
`

// EnsureKeepRunning gives the systemd service running this agent the
// settings above, as a drop-in, if it lacks them (they apply from its
// next start). Only as root, only under systemd, only for a ratlines unit.
func EnsureKeepRunning(logger *slog.Logger) {
	if os.Geteuid() != 0 || os.Getenv("INVOCATION_ID") == "" {
		return
	}
	unit := ownUnit()
	if !strings.HasPrefix(unit, "ratlines-agent") || !strings.HasSuffix(unit, ".service") {
		return
	}
	path := filepath.Join("/etc/systemd/system", unit+".d", "10-keep-running.conf")
	if b, err := os.ReadFile(path); err == nil && string(b) == KeepRunningUnit {
		return
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		logger.Warn("keep-running settings", "err", err)
		return
	}
	if err := os.WriteFile(path, []byte(KeepRunningUnit), 0o644); err != nil {
		logger.Warn("keep-running settings", "err", err)
		return
	}
	if out, err := exec.Command("systemctl", "daemon-reload").CombinedOutput(); err != nil {
		logger.Warn("keep-running settings: daemon-reload", "err", err, "out", strings.TrimSpace(string(out)))
		return
	}
	logger.Info("the service now always starts again if the agent stops", "unit", unit)
}

// ownUnit is the systemd unit this process runs in ("" if none).
func ownUnit() string {
	b, err := os.ReadFile("/proc/self/cgroup")
	if err != nil {
		return ""
	}
	for _, line := range strings.Split(strings.TrimSpace(string(b)), "\n") {
		parts := strings.Split(line, "/")
		for i := len(parts) - 1; i >= 0; i-- {
			if strings.HasSuffix(parts[i], ".service") {
				return parts[i]
			}
		}
	}
	return ""
}

// Wiped is what's left after a wipe: when, and why.
type Wiped struct {
	At     time.Time `json:"at"`
	Reason string    `json:"reason"`
}

func wipedPath(dir string) string { return filepath.Join(dir, "wiped.json") }

// MarkWiped notes a wipe in dir (no secret in it).
func MarkWiped(dir, reason string) {
	b, _ := json.Marshal(Wiped{At: time.Now().UTC(), Reason: reason})
	os.WriteFile(wipedPath(dir), b, 0o600)
}

// WipedState is the wipe noted in dir, when the device hasn't been added
// again since (no certificate yet). A certificate there clears the note.
func WipedState(dir string) (Wiped, bool) {
	b, err := os.ReadFile(wipedPath(dir))
	if err != nil {
		return Wiped{}, false
	}
	if _, err := os.Stat(filepath.Join(dir, "device.cert")); err == nil {
		os.Remove(wipedPath(dir)) // added again
		return Wiped{}, false
	}
	var w Wiped
	json.Unmarshal(b, &w)
	return w, true
}

// WatchStall ends the agent when alive() stops moving for longer than
// max: a stuck loop serves nobody, and the service starts it afresh.
func WatchStall(ctx context.Context, alive func() time.Time, max time.Duration, logger *slog.Logger, exit func()) {
	t := time.NewTicker(max / 4)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		if since := time.Since(alive()); since > max {
			logger.Error("the agent is stuck: starting it again", "stuck_for", since.Round(time.Second))
			exit()
			return
		}
	}
}
