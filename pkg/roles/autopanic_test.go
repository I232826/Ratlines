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
	if s.Unseen.Action != ActionWipe || s.Unseen.After != Duration(2*time.Minute) {
		t.Fatalf("server preset: %+v", s.Unseen)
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
