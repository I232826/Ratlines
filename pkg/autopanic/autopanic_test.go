package autopanic

import (
	"testing"
	"time"

	"github.com/I232826/Ratlines/pkg/roles"
)

type clock struct{ t time.Time }

func (c *clock) now() time.Time      { return c.t }
func (c *clock) add(d time.Duration) { c.t = c.t.Add(d) }
func h(n float64) roles.Duration     { return roles.Duration(time.Duration(n * float64(time.Hour))) }
func m(n int) roles.Duration         { return roles.Duration(time.Duration(n) * time.Minute) }
func actions(f []Fire) map[string]string {
	out := map[string]string{}
	for _, x := range f {
		out[x.Trigger] = string(x.Action)
	}
	return out
}

func TestServerWipesWhenUnseen(t *testing.T) {
	c := &clock{time.Unix(1e9, 0)}
	e := New(roles.AutopanicPresets["server"], c.now)
	c.add(90 * time.Second)
	if f := e.Check(); len(f) != 0 {
		t.Fatalf("fired early: %v", f)
	}
	e.Note(Seen) // a peer answered: the clock starts over
	c.add(110 * time.Second)
	if f := e.Check(); len(f) != 0 {
		t.Fatalf("fired despite being seen: %v", f)
	}
	c.add(15 * time.Second)
	if f := actions(e.Check()); f["unseen"] != "wipe" {
		t.Fatalf("no wipe after 2 min unseen: %v", f)
	}
	if f := e.Check(); len(f) != 0 {
		t.Fatalf("fired twice: %v", f)
	}
}

func TestPhoneCountdownCancelledByUnlock(t *testing.T) {
	c := &clock{time.Unix(1e9, 0)}
	e := New(roles.Autopanic{Preset: "phone"}.Effective(), c.now)
	e.Note(SimChanged)
	if f := e.Check(); len(f) != 0 {
		t.Fatalf("SIM change fired without its countdown: %v", f)
	}
	if st := e.State(); len(st.Pending) != 1 || st.Pending[0].Trigger != "sim_change" {
		t.Fatalf("no countdown: %+v", st)
	}
	c.add(5 * time.Minute)
	e.Note(Unlocked) // the owner
	e.Cancel()
	c.add(10 * time.Minute)
	if f := e.Check(); len(f) != 0 || len(e.State().Pending) != 0 {
		t.Fatalf("cancelled countdown still fired: %v %+v", f, e.State())
	}

	// Again, and nobody answers this time.
	e.Note(SimChanged)
	e.Check()
	c.add(11 * time.Minute)
	if f := actions(e.Check()); f["sim_change"] != "panic" {
		t.Fatalf("SIM swap didn't panic: %v", f)
	}
}

func TestFailedUnlocks(t *testing.T) {
	c := &clock{time.Unix(1e9, 0)}
	e := New(roles.Autopanic{FailedUnlocks: &roles.Trigger{Count: 3, Action: roles.ActionPanic}}, c.now)
	e.Note(FailedUnlock)
	e.Note(FailedUnlock)
	e.Note(Unlocked) // a right PIN resets the count
	e.Note(FailedUnlock)
	e.Note(FailedUnlock)
	if f := e.Check(); len(f) != 0 {
		t.Fatalf("fired at 2 after a reset: %v", f)
	}
	e.Note(FailedUnlock)
	if f := actions(e.Check()); f["failed_unlocks"] != "panic" {
		t.Fatalf("3 failures: %v", f)
	}
}

func TestQuarantineThenWipeUnlessRestored(t *testing.T) {
	c := &clock{time.Unix(1e9, 0)}
	cfg := roles.Autopanic{Unseen: &roles.Trigger{After: h(10), Action: roles.ActionSelfQuarantine, WipeAfter: h(24)}}
	e := New(cfg, c.now)
	c.add(11 * time.Hour)
	if f := actions(e.Check()); f["unseen"] != "quarantine" {
		t.Fatalf("no quarantine: %v", f)
	}
	c.add(23 * time.Hour)
	if f := e.Check(); len(f) != 0 {
		t.Fatalf("wiped early: %v", f)
	}
	c.add(2 * time.Hour)
	if f := actions(e.Check()); f["wipe_after"] != "wipe" {
		t.Fatalf("no wipe after the grace: %v", f)
	}

	// Restored in time: no wipe.
	e2 := New(cfg, c.now)
	c.add(11 * time.Hour)
	e2.Check()
	e2.Note(Restored)
	// Still unseen (the condition holds), but restored: no new quarantine,
	// and no wipe.
	c.add(30 * time.Hour)
	if f := e2.Check(); len(f) != 0 {
		t.Fatalf("restored device acted again: %v", f)
	}
	// Once seen and then lost again, it's a new episode.
	e2.Note(Seen)
	e2.Check()
	c.add(11 * time.Hour)
	if f := actions(e2.Check()); f["unseen"] != "quarantine" {
		t.Fatalf("new episode didn't fire: %v", f)
	}
}

func TestRearmsWhenConditionClears(t *testing.T) {
	c := &clock{time.Unix(1e9, 0)}
	e := New(roles.Autopanic{Unseen: &roles.Trigger{After: h(1), Action: roles.ActionWarn}}, c.now)
	c.add(61 * time.Minute)
	if f := actions(e.Check()); f["unseen"] != "warn" {
		t.Fatalf("%v", f)
	}
	e.Note(Seen)
	e.Check()
	c.add(61 * time.Minute)
	if f := actions(e.Check()); f["unseen"] != "warn" {
		t.Fatalf("didn't re-arm: %v", f)
	}
	_ = m
}
