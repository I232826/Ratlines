package roles

import (
	"fmt"
	"slices"
	"strings"
	"time"
)

// Resource is hardware only one person can use at a time: a gaming PC's
// GPU, a seat, a VM with a passed-through card (SHARING.md: exclusive
// resources). It is reached through one or more netshares (e.g. Sunshine's
// ports on the gaming PC); those shares are usable only by whoever holds
// the resource right now. Who holds it is decided by the coordinator from
// bookings, priority classes, presence at the machine and idle time, and
// published in Policy.Holds.
type Resource struct {
	Name string `json:"name"`
	// Device is the machine itself (it reports presence and idle time).
	Device string `json:"device"`
	// Shares reach the resource; they are exclusive to the holder.
	Shares []string `json:"shares"`
	// Classes, highest priority first: who may book it, and how much.
	Classes []Class `json:"classes"`
	// MaxSessionMinutes caps one booking (default 240).
	MaxSessionMinutes int `json:"max_session_minutes,omitempty"`
	// TurnMinutes turns on taking turns: nobody but the machine's owner
	// holds it longer than this in one go, people wait in line and get it
	// in order, and one's own bookings stay a turn apart so others get
	// theirs in between (0: off).
	TurnMinutes int `json:"turn_minutes,omitempty"`
	// IdleReleaseMinutes frees the slot when the holder's devices moved no
	// traffic through it for this long (default 15; -1 never).
	IdleReleaseMinutes int `json:"idle_release_minutes,omitempty"`
	// WarnMinutes is the notice a session gets before a higher class's
	// booking ends it (default 10).
	WarnMinutes int `json:"warn_minutes,omitempty"`
	// Presence: "blocks" (default) — someone at the machine (local input in
	// the last PresenceMinutes) blocks remote sessions; "ignore".
	Presence        string `json:"presence,omitempty"`
	PresenceMinutes int    `json:"presence_minutes,omitempty"` // default 5
	// Volunteer: every class but the first may hold it only while the
	// machine offers itself (its owner switched "offer" on), and never
	// while someone is at it.
	Volunteer bool `json:"volunteer,omitempty"`
	// Play makes it a cloud-gaming machine: whoever holds it gets a play
	// session (COMPUTE.md) in a container on it.
	Play *PlaySpec `json:"play,omitempty"`
	// OfferedBy is set when the machine itself announced the resource:
	// its owner shared it from the machine, and only the machine changes it.
	OfferedBy string `json:"offered_by,omitempty"`
}

// PlaySpec is how a resource's play sessions run.
type PlaySpec struct {
	// Image has ratlines-play as its entrypoint (play/Containerfile).
	Image   string   `json:"image"`
	Width   int      `json:"width,omitempty"`   // default 1920
	Height  int      `json:"height,omitempty"`  // default 1080
	FPS     int      `json:"fps,omitempty"`     // default 60
	Bitrate int      `json:"bitrate,omitempty"` // kbit/s, default 20000
	Command []string `json:"command,omitempty"` // default: Steam's gamepad UI
	// Performance holds the GPU at its high clocks while a session runs
	// (AMD: power_dpm_force_performance_level=high). Left to itself the
	// GPU idles in its lowest memory clock and encodes 1440p at a third of
	// the speed; it costs the owner power, so it's the owner's choice.
	Performance bool `json:"performance,omitempty"`
}

// Class is a priority class of a resource.
type Class struct {
	Name string `json:"name"`
	// For: roles, owner IDs ("user:…", "login:…"), HostOwner, or Wildcard.
	For []string `json:"for"`
	// WeeklyHours caps what one owner of this class may book per ISO week
	// (0: no cap).
	WeeklyHours float64 `json:"weekly_hours,omitempty"`
}

// HostOwner in a class's For: the owner of the resource's machine.
const HostOwner = "@host-owner"

// Booking reserves a resource for an owner.
type Booking struct {
	ID       string    `json:"id"`
	Resource string    `json:"resource"`
	Owner    string    `json:"owner"` // owner ID, or "device:<name>"
	Class    string    `json:"class"`
	From     time.Time `json:"from"`
	Until    time.Time `json:"until"`
	Created  time.Time `json:"created"`
	// Ended is set when the session was released early (by its owner, idle
	// time, the machine's owner returning) — the slot is free again.
	Ended  *time.Time `json:"ended,omitempty"`
	Reason string     `json:"reason,omitempty"`
}

// Active reports whether the booking covers t.
func (b Booking) Active(t time.Time) bool {
	return b.Ended == nil && !t.Before(b.From) && t.Before(b.Until)
}

// Hold is who holds a resource right now (computed, never set by hand).
type Hold struct {
	Resource string    `json:"resource"`
	Owner    string    `json:"owner"`
	Class    string    `json:"class"`
	Booking  string    `json:"booking"`
	Since    time.Time `json:"since"`
	// Until is when the session ends: its booking's end, or the start of a
	// higher class's booking.
	Until time.Time `json:"until"`
}

// Defaults applied to a resource's zero values.
func (r Resource) MaxSession() time.Duration { return minutesOr(r.MaxSessionMinutes, 240) }
func (r Resource) Warn() time.Duration       { return minutesOr(r.WarnMinutes, 10) }
func (r Resource) PresenceWindow() time.Duration {
	return minutesOr(r.PresenceMinutes, 5)
}

// IdleRelease is 0 when idle sessions are never released.
func (r Resource) IdleRelease() time.Duration {
	if r.IdleReleaseMinutes < 0 {
		return 0
	}
	return minutesOr(r.IdleReleaseMinutes, 15)
}

func minutesOr(m, def int) time.Duration {
	if m <= 0 {
		m = def
	}
	return time.Duration(m) * time.Minute
}

// MemberKey is who a device counts as for bookings and upkeep: its owner,
// or the device itself when it has none.
func MemberKey(m Member) string {
	if m.Owner != "" {
		return m.Owner
	}
	return "device:" + m.Name
}

// ClassOf is the highest class of r that m belongs to (index, or -1).
// hostOwner is the owner of r's machine.
func (r Resource) ClassOf(m Member, hostOwner string) int {
	key := MemberKey(m)
	for i, c := range r.Classes {
		for _, f := range c.For {
			switch {
			case f == Wildcard,
				f == HostOwner && m.Owner != "" && m.Owner == hostOwner,
				f == key,
				slices.Contains(m.Roles, f):
				return i
			}
		}
	}
	return -1
}

// Resource returns the named resource.
func (p Policy) Resource(name string) (Resource, bool) {
	for _, r := range p.Resources {
		if r.Name == name {
			return r, true
		}
	}
	return Resource{}, false
}

// ResourceOfShare is the resource a share reaches, if it is exclusive.
func (p Policy) ResourceOfShare(share string) (Resource, bool) {
	for _, r := range p.Resources {
		if slices.Contains(r.Shares, share) {
			return r, true
		}
	}
	return Resource{}, false
}

// HoldOf is the current hold on a resource.
func (p Policy) HoldOf(resource string) (Hold, bool) {
	for _, h := range p.Holds {
		if h.Resource == resource {
			return h, true
		}
	}
	return Hold{}, false
}

// ShareUsable reports whether device m may use share s now: a resource's
// share only by its holder, any other by the share's own rules.
func (p Policy) ShareUsable(s Netshare, m Member, gatewayOwner string) bool {
	if r, ok := p.ResourceOfShare(s.Name); ok {
		h, held := p.HoldOf(r.Name)
		return held && h.Owner == MemberKey(m)
	}
	return s.UsableBy(m, gatewayOwner) || p.Granted(s, m, time.Now())
}

func (p Policy) validateResources() error {
	names := map[string]bool{}
	taken := map[string]string{}
	for _, r := range p.Resources {
		if r.Name == "" || r.Device == "" {
			return fmt.Errorf("roles: resource needs a name and a device")
		}
		if names[r.Name] {
			return fmt.Errorf("roles: duplicate resource %q", r.Name)
		}
		names[r.Name] = true
		if len(r.Shares) == 0 && r.Play == nil {
			return fmt.Errorf("roles: resource %q: no shares reach it (and it's no play machine)", r.Name)
		}
		for _, sn := range r.Shares {
			s, ok := p.Share(sn)
			if !ok {
				return fmt.Errorf("roles: resource %q: no netshare %q", r.Name, sn)
			}
			if s.Kind == ShareExit || s.Kind == ShareSubnet {
				return fmt.Errorf("roles: resource %q: share %q must be a host or port share", r.Name, sn)
			}
			if other, dup := taken[sn]; dup {
				return fmt.Errorf("roles: share %q belongs to both %q and %q", sn, other, r.Name)
			}
			taken[sn] = r.Name
			for _, h := range p.Handouts {
				if h.Share == sn {
					return fmt.Errorf("roles: share %q is exclusive (resource %q): no handouts", sn, r.Name)
				}
			}
		}
		if len(r.Classes) == 0 {
			return fmt.Errorf("roles: resource %q: needs at least one class", r.Name)
		}
		for _, c := range r.Classes {
			if c.Name == "" || len(c.For) == 0 || c.WeeklyHours < 0 {
				return fmt.Errorf("roles: resource %q: each class needs a name and \"for\"", r.Name)
			}
			for _, f := range c.For {
				if _, ok := p.Lookup(f); ok || f == Wildcard || f == HostOwner || ownerIDLike(f) {
					continue
				}
				return fmt.Errorf("roles: resource %q class %q: unknown role or owner %q", r.Name, c.Name, f)
			}
		}
		if r.Play != nil && (r.Play.Image == "" || strings.HasPrefix(r.Play.Image, "-") || r.Play.Width < 0 || r.Play.Height < 0 || r.Play.FPS < 0 || r.Play.FPS > 240 || r.Play.Bitrate < 0) {
			return fmt.Errorf("roles: resource %q: play needs an image and sane picture settings", r.Name)
		}
		if r.Presence != "" && r.Presence != "blocks" && r.Presence != "ignore" {
			return fmt.Errorf("roles: resource %q: presence must be blocks or ignore", r.Name)
		}
	}
	return nil
}

func ownerIDLike(s string) bool {
	for _, p := range []string{"user:", "login:", "device:"} {
		if len(s) > len(p) && s[:len(p)] == p {
			return true
		}
	}
	return false
}
