package roles

import (
	"fmt"
	"time"
)

// Autopanic is what a device does on its own when it looks lost, seized
// or tampered with — set per role by the network's admins, enforced by
// each device on itself (pkg/autopanic). It complements the dead-man's
// switch, where *other* devices act on one that went silent: a device cut
// off from the network can't be told anything, but it can still destroy
// its own keys.
type Autopanic struct {
	// Preset fills in the triggers left unset: "phone", "laptop",
	// "desktop" or "server" (see AutopanicPresets).
	Preset string `json:"preset,omitempty"`

	// Unseen: no contact with any peer or the coordinator for After.
	Unseen *Trigger `json:"unseen,omitempty"`
	// Moved: away from home for After: neither the router of a network
	// it's known in (its home) nor any peer in sight. A machine that
	// stays put (a server) is only ever away when it's been taken: its
	// own devices being switched off (every night) doesn't count.
	Moved *Trigger `json:"moved,omitempty"`
	// NoUnlock: the device hasn't been unlocked for After (phones).
	NoUnlock *Trigger `json:"no_unlock,omitempty"`
	// SimChange: the SIM card was removed or swapped (phones).
	SimChange *Trigger `json:"sim_change,omitempty"`
	// FailedUnlocks: Count wrong unlock attempts in a row (phones; needs
	// the app's device-admin permission).
	FailedUnlocks *Trigger `json:"failed_unlocks,omitempty"`
	// Untrusted: none of TrustedDevices seen directly (not relayed) and
	// none of TrustedWiFi joined, for After.
	Untrusted *Trigger `json:"untrusted,omitempty"`

	TrustedDevices []string `json:"trusted_devices,omitempty"`
	TrustedWiFi    []string `json:"trusted_wifi,omitempty"`
}

// Trigger is one condition and what to do about it.
type Trigger struct {
	// After is how long the condition must hold (time-based triggers).
	After Duration `json:"after,omitempty"`
	// Count is the number of failed unlocks (FailedUnlocks).
	Count int `json:"count,omitempty"`
	// Action is what happens; ActionOff disables a preset's trigger.
	Action PanicAction `json:"action"`
	// Countdown, if set, warns first: the action only happens if nobody
	// cancels (unlocks the phone, or runs `ratlines-agent -autopanic-cancel`)
	// within it.
	Countdown Duration `json:"countdown,omitempty"`
	// WipeAfter, with ActionQuarantine: destroy the keys this long after
	// quarantining, unless an admin restored the device meanwhile.
	WipeAfter Duration `json:"wipe_after,omitempty"`
}

// PanicAction is what an autopanic trigger does.
type PanicAction string

const (
	// ActionOff disables the trigger.
	ActionOff PanicAction = "off"
	// ActionWarn only notifies.
	ActionWarn PanicAction = "warn"
	// ActionWipe destroys this device's keys locally (for a device that
	// can't reach the network to tell it anything).
	ActionWipe PanicAction = "wipe"
	// ActionSelfQuarantine has the device quarantine itself (reversible
	// by an admin), then wipe after WipeAfter if set.
	ActionSelfQuarantine PanicAction = "quarantine"
	// ActionPanic revokes the device everywhere and wipes its keys.
	ActionPanic PanicAction = "panic"
)

// Severity orders actions, for merging several roles' settings.
func (a PanicAction) Severity() int {
	switch a {
	case ActionWarn:
		return 1
	case ActionSelfQuarantine:
		return 2
	case ActionWipe:
		return 3
	case ActionPanic:
		return 4
	}
	return 0
}

func dur(d time.Duration) Duration { return Duration(d) }

// AutopanicPresets are starting points for common kinds of device.
var AutopanicPresets = map[string]Autopanic{
	// A phone goes offline for a night easily, but a swapped SIM or a
	// string of wrong PINs is what theft looks like.
	"phone": {
		Unseen:        &Trigger{After: dur(10 * time.Hour), Action: ActionSelfQuarantine, WipeAfter: dur(24 * time.Hour)},
		NoUnlock:      &Trigger{After: dur(72 * time.Hour), Action: ActionSelfQuarantine, Countdown: dur(15 * time.Minute), WipeAfter: dur(24 * time.Hour)},
		SimChange:     &Trigger{Action: ActionPanic, Countdown: dur(10 * time.Minute)},
		FailedUnlocks: &Trigger{Count: 10, Action: ActionPanic},
	},
	"laptop": {
		Unseen: &Trigger{After: dur(48 * time.Hour), Action: ActionSelfQuarantine, WipeAfter: dur(72 * time.Hour)},
	},
	"desktop": {
		Unseen: &Trigger{After: dur(72 * time.Hour), Action: ActionSelfQuarantine},
	},
	// A server never leaves home: away from it (unplugged, carried off,
	// started elsewhere) for half an hour, it wipes itself. Its own
	// devices being off doesn't count, nor a router restarting. A week
	// with nobody reaching it quarantines it (an owner lifts that).
	"server": {
		Moved:  &Trigger{After: dur(30 * time.Minute), Action: ActionWipe},
		Unseen: &Trigger{After: dur(7 * 24 * time.Hour), Action: ActionSelfQuarantine},
	},
}

// Effective is a with its preset filled in where a leaves a trigger unset.
func (a Autopanic) Effective() Autopanic {
	p, ok := AutopanicPresets[a.Preset]
	if !ok {
		return a
	}
	pick := func(own, preset *Trigger) *Trigger {
		if own != nil {
			return own
		}
		return preset
	}
	out := a
	out.Unseen = pick(a.Unseen, p.Unseen)
	out.Moved = pick(a.Moved, p.Moved)
	out.NoUnlock = pick(a.NoUnlock, p.NoUnlock)
	out.SimChange = pick(a.SimChange, p.SimChange)
	out.FailedUnlocks = pick(a.FailedUnlocks, p.FailedUnlocks)
	out.Untrusted = pick(a.Untrusted, p.Untrusted)
	return out
}

// Triggers lists a's triggers by name (nil entries skipped, off included).
func (a Autopanic) Triggers() map[string]*Trigger {
	out := map[string]*Trigger{}
	for name, t := range map[string]*Trigger{"unseen": a.Unseen, "moved": a.Moved, "no_unlock": a.NoUnlock, "sim_change": a.SimChange, "failed_unlocks": a.FailedUnlocks, "untrusted": a.Untrusted} {
		if t != nil {
			out[name] = t
		}
	}
	return out
}

// AutopanicFor merges the autopanic settings of a device's roles. For
// each trigger the strictest wins: the stronger action, then the shorter
// wait (After, Count, Countdown, WipeAfter). Trusted lists are joined.
func (p Policy) AutopanicFor(roleNames []string) Autopanic {
	var out Autopanic
	merge := func(cur, t *Trigger) *Trigger {
		if t == nil || t.Action == ActionOff {
			return cur
		}
		if cur == nil {
			c := *t
			return &c
		}
		if t.Action.Severity() != cur.Action.Severity() {
			if t.Action.Severity() > cur.Action.Severity() {
				c := *t
				return &c
			}
			return cur
		}
		c := *cur
		c.After = minDur(c.After, t.After)
		c.Countdown = minDur(c.Countdown, t.Countdown)
		c.WipeAfter = minDur(c.WipeAfter, t.WipeAfter)
		if t.Count > 0 && (c.Count == 0 || t.Count < c.Count) {
			c.Count = t.Count
		}
		return &c
	}
	for _, name := range roleNames {
		r, ok := p.Lookup(name)
		if !ok || r.Autopanic == nil {
			continue
		}
		a := r.Autopanic.Effective()
		out.Unseen = merge(out.Unseen, a.Unseen)
		out.Moved = merge(out.Moved, a.Moved)
		out.NoUnlock = merge(out.NoUnlock, a.NoUnlock)
		out.SimChange = merge(out.SimChange, a.SimChange)
		out.FailedUnlocks = merge(out.FailedUnlocks, a.FailedUnlocks)
		out.Untrusted = merge(out.Untrusted, a.Untrusted)
		out.TrustedDevices = append(out.TrustedDevices, a.TrustedDevices...)
		out.TrustedWiFi = append(out.TrustedWiFi, a.TrustedWiFi...)
	}
	return out
}

// Over is a with a machine's own rules on top: each trigger the owner
// set for the machine (off included) replaces what the roles say; the
// trusted lists too, when set.
func (a Autopanic) Over(own Autopanic) Autopanic {
	o := own.Effective()
	out := a
	pick := func(cur, mine *Trigger) *Trigger {
		if mine == nil {
			return cur
		}
		if mine.Action == ActionOff {
			return nil
		}
		c := *mine
		return &c
	}
	out.Unseen = pick(a.Unseen, o.Unseen)
	out.Moved = pick(a.Moved, o.Moved)
	out.NoUnlock = pick(a.NoUnlock, o.NoUnlock)
	out.SimChange = pick(a.SimChange, o.SimChange)
	out.FailedUnlocks = pick(a.FailedUnlocks, o.FailedUnlocks)
	out.Untrusted = pick(a.Untrusted, o.Untrusted)
	if o.TrustedDevices != nil {
		out.TrustedDevices = o.TrustedDevices
	}
	if o.TrustedWiFi != nil {
		out.TrustedWiFi = o.TrustedWiFi
	}
	return out
}

// Validate checks one machine's own rules.
func (a *Autopanic) Validate() error { return a.validate("this machine") }

// minDur is the smaller of two durations, where zero means "unset".
func minDur(a, b Duration) Duration {
	if a == 0 {
		return b
	}
	if b == 0 || a < b {
		return a
	}
	return b
}

func (a *Autopanic) validate(role string) error {
	if a == nil {
		return nil
	}
	if _, ok := AutopanicPresets[a.Preset]; a.Preset != "" && !ok {
		return fmt.Errorf("roles: %s: unknown autopanic preset %q (phone, laptop, desktop, server)", role, a.Preset)
	}
	for name, t := range a.Triggers() {
		switch t.Action {
		case ActionOff, ActionWarn, ActionWipe, ActionSelfQuarantine, ActionPanic:
		default:
			return fmt.Errorf("roles: %s: autopanic %s: unknown action %q", role, name, t.Action)
		}
		if t.Action == ActionOff {
			continue
		}
		switch name {
		case "failed_unlocks":
			if t.Count < 1 {
				return fmt.Errorf("roles: %s: autopanic failed_unlocks needs a count", role)
			}
		case "sim_change":
		default:
			if t.After <= 0 {
				return fmt.Errorf("roles: %s: autopanic %s needs an \"after\" time", role, name)
			}
		}
		if t.WipeAfter != 0 && t.Action != ActionSelfQuarantine {
			return fmt.Errorf("roles: %s: autopanic %s: wipe_after only goes with the quarantine action", role, name)
		}
	}
	if a.Untrusted != nil && a.Untrusted.Action != ActionOff && len(a.TrustedDevices) == 0 && len(a.TrustedWiFi) == 0 {
		return fmt.Errorf("roles: %s: autopanic untrusted needs trusted_devices or trusted_wifi", role)
	}
	return nil
}
