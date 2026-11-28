package agent

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"strconv"
	"sync"
	"time"

	"github.com/I232826/Ratlines/pkg/cert"
)

// KeyLock keeps the owner key locked on a mobile device that holds it
// (the owner has no stationary machine yet): it signs only for a short
// while after its owner unlocked it, with what the system already asks
// them for: fingerprint or PIN on a phone (the app asks), their own
// password or fingerprint on a laptop (polkit). The device's own
// housekeeping goes on while it's locked (cert.LoadOwnerIdentityUnlocked).
type KeyLock struct {
	// Window is how long one unlock lasts (default 5 minutes).
	Window time.Duration

	mu    sync.Mutex
	until time.Time
}

// PolkitAction is what polkit is asked about; the action file ships with
// the agent (packaging/org.ratlines.owner-key.policy).
const PolkitAction = "org.ratlines.owner-key"

// Gate is the cert package's lock: nil while unlocked.
func (l *KeyLock) Gate() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if time.Now().Before(l.until) {
		return nil
	}
	return cert.ErrOwnerKeyLocked
}

// Open unlocks it for the window.
func (l *KeyLock) Open() time.Time {
	w := l.Window
	if w <= 0 {
		w = 5 * time.Minute
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	l.until = time.Now().Add(w)
	return l.until
}

// Close locks it again at once.
func (l *KeyLock) Close() {
	l.mu.Lock()
	l.until = time.Time{}
	l.mu.Unlock()
}

// LockState is GET /identity/lock.
type LockState struct {
	Locked bool      `json:"locked"`
	Until  time.Time `json:"until,omitzero"`
}

// State says whether it's locked, and until when it's open.
func (l *KeyLock) State() any {
	l.mu.Lock()
	defer l.mu.Unlock()
	if time.Now().Before(l.until) {
		return LockState{Until: l.until}
	}
	return LockState{Locked: true}
}

// UnlockFor asks polkit whether the user running process pid may use the
// owner key; polkit asks them (their password, or fingerprint where the
// system uses it for sign-in). Without Ratlines' polkit action installed,
// it asks the way the system asks for admin rights.
func (l *KeyLock) UnlockFor(ctx context.Context, pid int) (any, error) {
	if pid <= 0 {
		return nil, errors.New("can't tell who's asking")
	}
	action := PolkitAction
	if _, err := os.Stat("/usr/share/polkit-1/actions/" + PolkitAction + ".policy"); err != nil {
		action = "org.freedesktop.policykit.exec"
	}
	ctx, cancel := context.WithTimeout(ctx, 3*time.Minute)
	defer cancel()
	err := exec.CommandContext(ctx, "pkcheck", "--action-id", action, "--process", strconv.Itoa(pid), "--allow-user-interaction").Run()
	if err != nil {
		var ee *exec.ExitError
		if errors.As(err, &ee) && ee.ExitCode() == 3 {
			return nil, errors.New("not unlocked")
		}
		if errors.As(err, &ee) {
			return nil, errors.New("not unlocked: that wasn't confirmed")
		}
		return nil, err
	}
	return LockState{Until: l.Open()}, nil
}
