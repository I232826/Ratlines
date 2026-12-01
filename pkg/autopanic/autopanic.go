// Package autopanic decides when a device should act on itself because it
// looks lost, seized or tampered with (see roles.Autopanic). It is pure
// logic driven by events and a clock; the agent feeds it what it observes
// and carries out what it decides.
package autopanic

import (
	"sort"
	"sync"
	"time"

	"github.com/I232826/Ratlines/pkg/roles"
)

// Event is something the device observed.
type Event string

const (
	// Seen: contact with the network (a peer handshake, a coordinator sync).
	Seen Event = "seen"
	// TrustedSeen: a trusted device seen directly, or a trusted Wi-Fi joined.
	TrustedSeen Event = "trusted_seen"
	// HomeSeen: on a network it's known in (its router is one of home's).
	HomeSeen Event = "home_seen"
	// Unlocked: the user unlocked the device — also proves they're there.
	Unlocked Event = "unlocked"
	// FailedUnlock: a wrong PIN/password.
	FailedUnlock Event = "failed_unlock"
	// SimChanged: the SIM was removed or swapped.
	SimChanged Event = "sim_changed"
	// Restored: an admin lifted this device's quarantine.
	Restored Event = "restored"
)

// Fire is a decision to act now.
type Fire struct {
	Trigger string            `json:"trigger"` // "unseen", ..., or "wipe_after"
	Action  roles.PanicAction `json:"action"`
}

// Pending is a countdown that will fire unless cancelled.
type Pending struct {
	Trigger  string            `json:"trigger"`
	Action   roles.PanicAction `json:"action"`
	Deadline time.Time         `json:"deadline"`
}

// State is what the engine is waiting on, for status pages.
type State struct {
	Pending       []Pending `json:"pending,omitempty"`
	Fired         []string  `json:"fired,omitempty"`
	QuarantinedAt time.Time `json:"quarantined_at,omitempty"`
	WipeAt        time.Time `json:"wipe_at,omitempty"`
}

// Engine tracks the conditions. Safe for concurrent use.
type Engine struct {
	mu  sync.Mutex
	cfg roles.Autopanic
	now func() time.Time

	lastSeen, lastUnlock, lastTrusted, lastHome time.Time
	failed                                      int
	simChanged                                  bool

	pending map[string]Pending
	fired   map[string]bool
	// quarantined is when a self-quarantine happened, and the wait before
	// wiping (0: none).
	quarantinedAt time.Time
	wipeAfter     time.Duration
}

// New starts with every clock at now: nothing counts as overdue just
// because the device (or the agent) just started.
func New(cfg roles.Autopanic, now func() time.Time) *Engine {
	if now == nil {
		now = time.Now
	}
	t := now()
	return &Engine{cfg: cfg, now: now, lastSeen: t, lastUnlock: t, lastTrusted: t, lastHome: t, pending: map[string]Pending{}, fired: map[string]bool{}}
}

// SetConfig replaces the settings (the policy can change at any time).
func (e *Engine) SetConfig(cfg roles.Autopanic) {
	e.mu.Lock()
	e.cfg = cfg
	e.mu.Unlock()
}

// Config is the settings in force.
func (e *Engine) Config() roles.Autopanic {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.cfg
}

// Note records an event.
func (e *Engine) Note(ev Event) {
	e.mu.Lock()
	defer e.mu.Unlock()
	t := e.now()
	switch ev {
	case Seen:
		e.lastSeen = t
	case TrustedSeen:
		e.lastTrusted = t
	case HomeSeen:
		e.lastHome = t
	case Unlocked:
		// The owner is here: cancel every countdown.
		e.lastUnlock, e.failed = t, 0
		e.pending = map[string]Pending{}
	case FailedUnlock:
		e.failed++
	case SimChanged:
		e.simChanged = true
	case Restored:
		// An admin decided this device is fine: no wipe. The triggers that
		// got it here stay spent until their condition clears, so it
		// doesn't quarantine itself straight away again.
		e.quarantinedAt, e.wipeAfter = time.Time{}, 0
		delete(e.fired, "wipe_after")
	}
}

// Cancel is the owner saying "it's me, all is well" (from an unlocked
// device, or the agent's command line): countdowns stop and every
// condition starts over — the SIM change included, as acknowledged.
func (e *Engine) Cancel() {
	e.mu.Lock()
	defer e.mu.Unlock()
	t := e.now()
	e.pending = map[string]Pending{}
	e.lastSeen, e.lastUnlock, e.lastTrusted, e.lastHome = t, t, t, t
	e.failed, e.simChanged = 0, false
}

// Check evaluates the conditions at the current time and returns what to
// do now. A trigger fires once per episode: it re-arms when its
// condition clears.
func (e *Engine) Check() []Fire {
	e.mu.Lock()
	defer e.mu.Unlock()
	t := e.now()
	var out []Fire
	held := func(name string, tr *roles.Trigger) bool {
		switch name {
		case "unseen":
			return t.Sub(e.lastSeen) >= time.Duration(tr.After)
		case "moved":
			// Home's router out of sight, and no peer either: a peer
			// reaching it means it's where its network expects it.
			after := time.Duration(tr.After)
			return t.Sub(e.lastHome) >= after && t.Sub(e.lastSeen) >= after
		case "no_unlock":
			return t.Sub(e.lastUnlock) >= time.Duration(tr.After)
		case "untrusted":
			return t.Sub(e.lastTrusted) >= time.Duration(tr.After)
		case "failed_unlocks":
			return tr.Count > 0 && e.failed >= tr.Count
		case "sim_change":
			return e.simChanged
		}
		return false
	}
	names := make([]string, 0, 5)
	trigs := e.cfg.Triggers()
	for n := range trigs {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, name := range names {
		tr := trigs[name]
		if tr.Action == roles.ActionOff {
			continue
		}
		if !held(name, tr) {
			delete(e.pending, name)
			delete(e.fired, name)
			continue
		}
		if e.fired[name] {
			continue
		}
		if cd := time.Duration(tr.Countdown); cd > 0 {
			p, ok := e.pending[name]
			if !ok {
				e.pending[name] = Pending{Trigger: name, Action: tr.Action, Deadline: t.Add(cd)}
				continue
			}
			if t.Before(p.Deadline) {
				continue
			}
			delete(e.pending, name)
		}
		e.fired[name] = true
		out = append(out, Fire{Trigger: name, Action: tr.Action})
		if tr.Action == roles.ActionSelfQuarantine && tr.WipeAfter > 0 && e.quarantinedAt.IsZero() {
			e.quarantinedAt, e.wipeAfter = t, time.Duration(tr.WipeAfter)
		}
	}
	if !e.quarantinedAt.IsZero() && e.wipeAfter > 0 && t.Sub(e.quarantinedAt) >= e.wipeAfter && !e.fired["wipe_after"] {
		e.fired["wipe_after"] = true
		out = append(out, Fire{Trigger: "wipe_after", Action: roles.ActionWipe})
	}
	return out
}

// State reports countdowns and what has fired.
func (e *Engine) State() State {
	e.mu.Lock()
	defer e.mu.Unlock()
	var st State
	for _, p := range e.pending {
		st.Pending = append(st.Pending, p)
	}
	sort.Slice(st.Pending, func(i, j int) bool { return st.Pending[i].Deadline.Before(st.Pending[j].Deadline) })
	for n := range e.fired {
		st.Fired = append(st.Fired, n)
	}
	sort.Strings(st.Fired)
	st.QuarantinedAt = e.quarantinedAt
	if !e.quarantinedAt.IsZero() && e.wipeAfter > 0 {
		st.WipeAt = e.quarantinedAt.Add(e.wipeAfter)
	}
	return st
}
