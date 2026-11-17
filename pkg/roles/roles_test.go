package roles

import (
	"encoding/json"
	"testing"
	"time"
)

func TestDefaultPolicyIsValid(t *testing.T) {
	if err := DefaultPolicy().Validate(); err != nil {
		t.Fatalf("DefaultPolicy is not valid: %v", err)
	}
}

func TestValidateRejectsDuplicateAndUndefined(t *testing.T) {
	dup := Policy{Roles: []Role{{Name: "a"}, {Name: "a"}}}
	if err := dup.Validate(); err == nil {
		t.Fatal("expected error for duplicate role name")
	}

	empty := Policy{Roles: []Role{{Name: ""}}}
	if err := empty.Validate(); err == nil {
		t.Fatal("expected error for empty role name")
	}

	dangling := Policy{Roles: []Role{
		{Name: "a", Rules: []Rule{{To: []string{"ghost"}}}},
	}}
	if err := dangling.Validate(); err == nil {
		t.Fatal("expected error for rule referencing undefined role")
	}
}

func TestGuestCannotReachOtherGuestsOrDesktops(t *testing.T) {
	g := DefaultPolicy().Resolve([]string{"guest"})

	if !g.CanReachDevice([]string{"server"}) {
		t.Error("guest should reach servers")
	}
	if g.CanReachDevice([]string{"guest"}) {
		t.Error("guest must not reach other guests (no lateral movement)")
	}
	if g.CanReachDevice([]string{"desktop"}) {
		t.Error("guest must not reach desktops")
	}
	if g.CanReachDevice([]string{"mobile"}) {
		t.Error("guest must not reach mobiles")
	}
}

func TestMobileHasNoStorageCapability(t *testing.T) {
	mobile := DefaultPolicy().Resolve([]string{"mobile"})
	if mobile.Has(CapStorageNode) {
		t.Error("mobile role must not be storage-node eligible")
	}

	server := DefaultPolicy().Resolve([]string{"server"})
	if !server.Has(CapStorageNode) {
		t.Error("server role should be storage-node eligible")
	}
}

func TestOwnerWildcardReachesEverything(t *testing.T) {
	g := DefaultPolicy().Resolve([]string{"owner"})
	for _, role := range []string{"server", "desktop", "mobile", "guest", "some-custom-role"} {
		if !g.CanReachDevice([]string{role}) {
			t.Errorf("owner should reach %q", role)
		}
	}
	if !g.Has(CapAdmin) || !g.Has(CapRevoke) {
		t.Error("owner should have admin and revoke capabilities")
	}
	if !g.CanAccessChannel("anything") {
		t.Error("owner should access any channel")
	}
}

func TestGrantsAreAdditiveAcrossRoles(t *testing.T) {
	// A device holding both guest and mobile gets the union: guest alone
	// cannot reach desktops, but mobile can.
	g := DefaultPolicy().Resolve([]string{"guest", "mobile"})
	if !g.CanReachDevice([]string{"desktop"}) {
		t.Error("expected union of guest+mobile to reach desktops")
	}
}

func TestResolveIgnoresUnknownRoles(t *testing.T) {
	g := DefaultPolicy().Resolve([]string{"nonexistent"})
	if g.CanReachDevice([]string{"server"}) {
		t.Error("unknown role should grant nothing")
	}
	if len(g.ReachableRoles()) != 0 {
		t.Errorf("expected no reachable roles, got %v", g.ReachableRoles())
	}
}

func TestGuestHasNoChannelsByDefault(t *testing.T) {
	g := DefaultPolicy().Resolve([]string{"guest"})
	if g.CanAccessChannel("general") {
		t.Error("guest should have no channel access by default")
	}
}

func TestDeadMansSwitchStrictestRoleWins(t *testing.T) {
	p := Policy{Roles: []Role{
		{Name: "slow", HeartbeatGrace: Duration(72 * time.Hour)},
		{Name: "fast", HeartbeatGrace: Duration(15 * time.Minute)},
		{Name: "harsh", HeartbeatGrace: Duration(24 * time.Hour), TimeoutAction: ActionHardRevoke},
		{Name: "off"},
	}}
	cases := []struct {
		roles  []string
		grace  time.Duration
		action TimeoutAction
	}{
		{[]string{"off"}, 0, ""},
		{[]string{"slow"}, 72 * time.Hour, ActionQuarantine},
		{[]string{"slow", "fast"}, 15 * time.Minute, ActionQuarantine},
		{[]string{"fast", "harsh"}, 15 * time.Minute, ActionHardRevoke},
		{[]string{"off", "slow"}, 72 * time.Hour, ActionQuarantine},
	}
	for _, c := range cases {
		g, a := p.Resolve(c.roles).DeadMansSwitch()
		if g != c.grace || a != c.action {
			t.Errorf("%v: got (%s, %q), want (%s, %q)", c.roles, g, a, c.grace, c.action)
		}
	}
}

func TestDeadMansSwitchValidationAndJSON(t *testing.T) {
	var p Policy
	if err := json.Unmarshal([]byte(`{"roles":[{"name":"r","heartbeat_grace":"90m","timeout_action":"hard_revoke"}]}`), &p); err != nil {
		t.Fatal(err)
	}
	if g, a := p.Resolve([]string{"r"}).DeadMansSwitch(); g != 90*time.Minute || a != ActionHardRevoke {
		t.Errorf("parsed (%s, %q)", g, a)
	}
	if err := json.Unmarshal([]byte(`{"roles":[{"name":"r","heartbeat_grace":30}]}`), &p); err == nil {
		t.Error("a bare number grace was accepted (seconds? minutes?)")
	}
	bad := []Policy{
		{Roles: []Role{{Name: "r", HeartbeatGrace: Duration(time.Second)}}},
		{Roles: []Role{{Name: "r", TimeoutAction: "explode"}}},
	}
	for _, b := range bad {
		if err := b.Validate(); err == nil {
			t.Errorf("accepted %+v", b.Roles[0])
		}
	}
	if err := DefaultPolicy().Validate(); err != nil {
		t.Errorf("default policy invalid: %v", err)
	}
}
