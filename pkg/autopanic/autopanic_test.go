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

// A server alone at home (its owner's devices all off for the night, the
// router restarting) stays as it is; carried off (away from home's router,
// nobody reaching it) it wipes itself.
func TestServerWipesOnlyWhenMoved(t *testing.T) {
	c := &clock{time.Unix(1e9, 0)}
	e := New(roles.Autopanic{Preset: "server"}.Effective(), c.now)
	// The night: no peer at all for 10 hours, home's router in sight
	// (but for a 20-minute router restart).
	for i := 0; i < 600; i++ {
		c.add(time.Minute)
		if i < 300 || i > 320 {
			e.Note(HomeSeen)
		}
		if f := e.Check(); len(f) != 0 {
			t.Fatalf("a quiet night at home fired %v after %d min", f, i+1)
		}
	}
	// Somewhere else: no home router, nobody reaching it.
	c.add(29 * time.Minute)
	if f := e.Check(); len(f) != 0 {
		t.Fatalf("fired early: %v", f)
	}
	c.add(2 * time.Minute)
	if f := actions(e.Check()); f["moved"] != "wipe" {
		t.Fatalf("no wipe away from home: %v", f)
	}
	if f := e.Check(); len(f) != 0 {
		t.Fatalf("fired twice: %v", f)
	}
}

// Away from home but its own devices reach it (a new router): it's where
// its network expects it.
func TestServerReachedAwayFromHomeStays(t *testing.T) {
	c := &clock{time.Unix(1e9, 0)}
	e := New(roles.Autopanic{Preset: "server"}.Effective(), c.now)
	for i := 0; i < 120; i++ {
		c.add(time.Minute)
		if i%20 == 0 {
			e.Note(Seen)
		}
		if f := e.Check(); len(f) != 0 {
			t.Fatalf("fired while reached: %v", f)
		}
	}
	// A week with nobody reaching it, at home: quarantine, no wipe.
	for i := 0; i < 7*24; i++ {
		c.add(time.Hour)
		e.Note(HomeSeen)
		for _, f := range e.Check() {
			if f.Action == roles.ActionWipe {
				t.Fatalf("wiped at home: %v", f)
			}
			if f.Trigger == "unseen" && f.Action == roles.ActionSelfQuarantine && i < 7*24-2 {
				t.Fatalf("quarantined after %d h", i+1)
			}
		}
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
