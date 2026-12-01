package roles

import (
	"encoding/json"
	"testing"
	"time"
)

func TestAutopanicPresetsAndOverrides(t *testing.T) {
	var p Policy
	err := json.Unmarshal([]byte(`{"roles":[
	  {"name":"mobile","autopanic":{"preset":"phone","unseen":{"after":"8h","action":"quarantine","wipe_after":"12h"},"sim_change":{"action":"off"}}},
	  {"name":"server","autopanic":{"preset":"server"}},
	  {"name":"careful","autopanic":{"unseen":{"after":"4h","action":"quarantine"},"failed_unlocks":{"count":5,"action":"panic"}}}
	]}`), &p)
	if err != nil {
		t.Fatal(err)
	}
	if err := p.Validate(); err != nil {
		t.Fatal(err)
	}
	m := p.AutopanicFor([]string{"mobile"})
	if m.Unseen.After != Duration(8*time.Hour) || m.Unseen.WipeAfter != Duration(12*time.Hour) {
		t.Fatalf("override lost: %+v", m.Unseen)
	}
	if m.SimChange != nil {
		t.Fatalf("sim_change was switched off: %+v", m.SimChange)
	}
	if m.FailedUnlocks == nil || m.FailedUnlocks.Count != 10 || m.NoUnlock == nil {
		t.Fatalf("preset not filled in: %+v %+v", m.FailedUnlocks, m.NoUnlock)
	}
	s := p.AutopanicFor([]string{"server"})
	// A server wipes only when carried off, never for being alone.
	if s.Moved == nil || s.Moved.Action != ActionWipe || s.Moved.After != Duration(30*time.Minute) {
		t.Fatalf("server preset moved: %+v", s.Moved)
	}
	if s.Unseen == nil || s.Unseen.Action == ActionWipe || s.Unseen.Action == ActionPanic {
		t.Fatalf("server preset unseen wipes: %+v", s.Unseen)
	}
	// Two roles: the strictest per trigger.
	both := p.AutopanicFor([]string{"mobile", "careful"})
	if both.Unseen.After != Duration(4*time.Hour) || both.Unseen.Action != ActionSelfQuarantine {
		t.Fatalf("merged unseen: %+v", both.Unseen)
	}
	if both.FailedUnlocks.Count != 5 {
		t.Fatalf("merged failed_unlocks: %+v", both.FailedUnlocks)
	}
	if none := p.AutopanicFor([]string{"nobody"}); len(none.Triggers()) != 0 {
		t.Fatal("triggers for an unknown role")
	}
}

func TestAutopanicValidation(t *testing.T) {
	bad := []string{
		`{"roles":[{"name":"r","autopanic":{"preset":"toaster"}}]}`,
		`{"roles":[{"name":"r","autopanic":{"unseen":{"action":"explode","after":"1h"}}}]}`,
		`{"roles":[{"name":"r","autopanic":{"unseen":{"action":"wipe"}}}]}`,
		`{"roles":[{"name":"r","autopanic":{"failed_unlocks":{"action":"panic"}}}]}`,
		`{"roles":[{"name":"r","autopanic":{"unseen":{"action":"panic","after":"1h","wipe_after":"1h"}}}]}`,
		`{"roles":[{"name":"r","autopanic":{"untrusted":{"action":"wipe","after":"1h"}}}]}`,
	}
	for _, b := range bad {
		var p Policy
		if err := json.Unmarshal([]byte(b), &p); err != nil {
			t.Fatal(err)
		}
		if p.Validate() == nil {
			t.Errorf("accepted: %s", b)
		}
	}
}

// A machine's own rules replace the roles' trigger by trigger.
func TestAutopanicOver(t *testing.T) {
	roles := Autopanic{
		Unseen:    &Trigger{After: Duration(2 * time.Minute), Action: ActionWipe},
		SimChange: &Trigger{Action: ActionPanic},
	}
	own := Autopanic{
		Unseen:         &Trigger{Action: ActionOff},
		Untrusted:      &Trigger{After: Duration(time.Hour), Action: ActionWarn},
		TrustedDevices: []string{"stag"},
	}
	if err := own.Validate(); err != nil {
		t.Fatal(err)
	}
	got := roles.Over(own)
	if got.Unseen != nil {
		t.Fatal("off didn't switch the roles' trigger off")
	}
	if got.SimChange == nil || got.SimChange.Action != ActionPanic {
		t.Fatal("a trigger the machine didn't set was lost")
	}
	if got.Untrusted == nil || got.Untrusted.Action != ActionWarn || len(got.TrustedDevices) != 1 {
		t.Fatal("the machine's own trigger wasn't added")
	}
	// A preset on the machine counts as its own rules.
	if p := (Autopanic{}).Over(Autopanic{Preset: "server"}); p.Moved == nil || p.Moved.Action != ActionWipe || p.Unseen == nil {
		t.Fatal("preset not applied")
	}
	bad := Autopanic{Unseen: &Trigger{Action: "explode", After: 1}}
	if bad.Validate() == nil {
		t.Fatal("unknown action accepted")
	}
}
