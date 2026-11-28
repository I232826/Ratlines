package coord

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"time"

	"github.com/I232826/Ratlines/pkg/roles"
)

// Dead-man's switch (ARCHITECTURE.md §7).
//
// Every announce is a check-in. A device whose roles set heartbeat_grace
// and that has been silent longer than that is quarantined (cut off, an
// admin can restore it) or hard-revoked (permanent), per its roles'
// timeout_action. A quarantined device that comes back online stays
// quarantined: a stolen phone reconnecting is exactly the case this is
// for, so only an admin decides. The clock only runs for devices that
// have checked in at least once, so enrolling a device that hasn't been
// set up yet doesn't trip it.

// DefaultWatchdogInterval is how often the coordinator checks for
// devices that went quiet.
const DefaultWatchdogInterval = 30 * time.Second

// RunWatchdog checks the dead-man's switch on every interval until ctx
// is cancelled.
func (s *Server) RunWatchdog(ctx context.Context, interval time.Duration, logger *slog.Logger) {
	if interval <= 0 {
		interval = DefaultWatchdogInterval
	}
	if logger == nil {
		logger = slog.Default()
	}
	t := time.NewTicker(interval)
	defer t.Stop()
	// Bookings start and end on the minute: holds are checked more often.
	holds := time.NewTicker(5 * time.Second)
	defer holds.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case now := <-holds.C:
			s.RefreshHolds(now)
		case now := <-t.C:
			for _, a := range s.CheckDeadMansSwitch(now) {
				logger.Warn("dead-man's switch", "device", a.Name, "action", a.Action, "silent_for", a.SilentFor.Round(time.Second))
			}
		}
	}
}

// SwitchAction is one device the dead-man's switch acted on.
type SwitchAction struct {
	Name      string
	PublicKey string
	Action    roles.TimeoutAction
	SilentFor time.Duration
}

// CheckDeadMansSwitch quarantines or revokes every device that has been
// silent past its grace at time now, and returns what it did.
func (s *Server) CheckDeadMansSwitch(now time.Time) []SwitchAction {
	s.mu.Lock()
	var acted []SwitchAction
	for _, d := range s.net.Devices {
		if s.net.IsCutOff(d.PublicKey) {
			continue
		}
		grace, action := s.net.Policy.Resolve(d.Roles).DeadMansSwitch()
		last, seen := s.switchClock(d.Name)
		if grace == 0 || !seen || now.Sub(last) <= grace {
			continue
		}
		silent := now.Sub(last)
		reason := fmt.Sprintf("dead-man's switch: no check-in for %s (grace %s)", silent.Round(time.Second), grace)
		if action == roles.ActionHardRevoke {
			s.net.Revoked = append(s.net.Revoked, d.PublicKey)
		} else {
			s.net.Quarantined = append(s.net.Quarantined, Quarantine{PublicKey: d.PublicKey, Name: d.Name, Since: now.UTC(), Reason: reason})
		}
		acted = append(acted, SwitchAction{Name: d.Name, PublicKey: d.PublicKey, Action: action, SilentFor: silent})
	}
	s.mu.Unlock()

	if len(acted) > 0 {
		s.persist()
		for _, a := range acted {
			s.broadcast(Event{Type: string(a.Action), Data: map[string]string{"name": a.Name, "public_key": a.PublicKey, "reason": "dead-man's switch"}})
		}
	}
	return acted
}

// switchClock is when a device's dead-man's switch last reset: its last
// check-in, or a restore if that's later. Caller holds the lock.
func (s *Server) switchClock(name string) (time.Time, bool) {
	last, seen := s.lastSeen[name]
	if r, ok := s.restoredAt[name]; ok && r.After(last) {
		return r, true
	}
	return last, seen
}

// Quarantine cuts a device off until an admin restores it. It reports
// whether anything changed.
func (s *Server) Quarantine(publicKey, reason string) bool {
	s.mu.Lock()
	if s.net.IsCutOff(publicKey) {
		s.mu.Unlock()
		return false
	}
	name := ""
	for _, d := range s.net.Devices {
		if d.PublicKey == publicKey {
			name = d.Name
		}
	}
	s.net.Quarantined = append(s.net.Quarantined, Quarantine{PublicKey: publicKey, Name: name, Since: time.Now().UTC(), Reason: reason})
	s.mu.Unlock()
	s.persist()
	s.broadcast(Event{Type: "quarantine", Data: map[string]string{"name": name, "public_key": publicKey, "reason": reason}})
	return true
}

// Restore lifts a quarantine. The device's check-in clock restarts now,
// so the switch doesn't immediately fire again for a device that is
// still offline. Revocations can't be restored.
func (s *Server) Restore(publicKey string) bool {
	s.mu.Lock()
	kept := s.net.Quarantined[:0]
	var lifted *Quarantine
	for _, q := range s.net.Quarantined {
		if q.PublicKey == publicKey {
			q := q
			lifted = &q
			continue
		}
		kept = append(kept, q)
	}
	s.net.Quarantined = kept
	if lifted != nil {
		s.net.Lost = slices.DeleteFunc(s.net.Lost, func(l Lost) bool { return l.PublicKey == publicKey }) // found again
	}
	if lifted != nil && lifted.Name != "" {
		// Restart the clock without pretending the device checked in.
		s.restoredAt[lifted.Name] = time.Now()
	}
	s.mu.Unlock()
	if lifted == nil {
		return false
	}
	s.persist()
	s.broadcast(Event{Type: "restore", Data: map[string]string{"name": lifted.Name, "public_key": publicKey}})
	return true
}

// persist writes the network state (with its revocations and
// quarantines) to the state file, if there is one. Revocations must
// survive a coordinator restart.
func (s *Server) persist() {
	if err := s.saveState(); err != nil {
		slog.Error("could not save network state; revocations/quarantines will be lost on restart", "err", err)
	}
}

func (s *Server) saveState() error {
	if s.statePath == "" {
		return nil
	}
	s.mu.RLock()
	data, err := json.MarshalIndent(s.net, "", "  ")
	s.mu.RUnlock()
	if err != nil {
		return err
	}
	tmp := s.statePath + ".tmp"
	if err := os.WriteFile(tmp, data, 0o644); err != nil {
		return err
	}
	if err := os.Rename(tmp, s.statePath); err != nil {
		os.Remove(tmp)
		return err
	}
	if dir, err := os.Open(filepath.Dir(s.statePath)); err == nil {
		dir.Sync()
		dir.Close()
	}
	return nil
}

// --- HTTP

// handlePanic lets a device revoke itself: the duress / "revoke me now"
// action. Only a signed request from the device itself works — the admin
// token is refused here, since panic is about this device's own key.
func (s *Server) handlePanic(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	p, err := s.principal(r)
	if err != nil || p.device == "" {
		http.Error(w, "unauthorized: panic needs a request signed by the device itself", http.StatusUnauthorized)
		return
	}
	s.mu.RLock()
	d, ok := s.net.Device(p.device)
	s.mu.RUnlock()
	if !ok {
		http.Error(w, "unknown device", http.StatusNotFound)
		return
	}
	s.Revoke(d.PublicKey)
	s.broadcast(Event{Type: "revoke", Data: map[string]string{"name": d.Name, "public_key": d.PublicKey, "reason": "panic: revoked by the device itself"}})
	w.WriteHeader(http.StatusOK)
}

// handleQuarantineSelf: a device quarantining itself (autopanic). Like
// panic, it needs a request signed by the device; unlike panic, an admin
// can undo it.
func (s *Server) handleQuarantineSelf(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	p, err := s.principal(r)
	if err != nil || p.device == "" {
		http.Error(w, "unauthorized: needs a request signed by the device itself", http.StatusUnauthorized)
		return
	}
	s.mu.RLock()
	d, ok := s.net.Device(p.device)
	s.mu.RUnlock()
	if !ok {
		http.Error(w, "unknown device", http.StatusNotFound)
		return
	}
	var body struct {
		Reason string `json:"reason"`
	}
	_ = json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&body)
	reason := "autopanic: quarantined by the device itself"
	if body.Reason != "" {
		reason = "autopanic: " + body.Reason
	}
	s.Quarantine(d.PublicKey, reason)
	w.WriteHeader(http.StatusOK)
}

func (s *Server) handleAdminQuarantine(w http.ResponseWriter, r *http.Request) {
	s.handleKeyAction(w, r, func(key, reason string) bool {
		if reason == "" {
			reason = "quarantined by an admin"
		}
		return s.Quarantine(key, reason)
	})
}

func (s *Server) handleAdminRestore(w http.ResponseWriter, r *http.Request) {
	s.handleKeyAction(w, r, func(key, _ string) bool { return s.Restore(key) })
}

func (s *Server) handleKeyAction(w http.ResponseWriter, r *http.Request, do func(key, reason string) bool) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if !s.adminAuthorized(r) {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	var req struct {
		PublicKey string `json:"public_key"`
		Reason    string `json:"reason"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.PublicKey == "" {
		http.Error(w, "bad request: public_key required", http.StatusBadRequest)
		return
	}
	if !do(req.PublicKey, req.Reason) {
		http.Error(w, "nothing to do: device not found in that state", http.StatusConflict)
		return
	}
	w.WriteHeader(http.StatusOK)
}
