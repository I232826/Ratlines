// Package presence tells whether someone is at this machine: the last
// physical input (keyboard, mouse, gamepad). Remote-play tools inject
// input through virtual devices (Sunshine's uinput devices); those don't
// count, so a remote player never looks like someone sitting there.
package presence

import (
	"sync"
	"time"
)

// Watcher tracks the last physical input.
type Watcher struct {
	mu   sync.Mutex
	last time.Time
}

// Last is when someone last touched a physical input device (zero:
// unknown, or nobody since the watcher started).
func (w *Watcher) Last() time.Time {
	if w == nil {
		return time.Time{}
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.last
}

// Touch records input now.
func (w *Watcher) Touch(t time.Time) {
	w.mu.Lock()
	if t.After(w.last) {
		w.last = t
	}
	w.mu.Unlock()
}
