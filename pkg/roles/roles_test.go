package roles

import "testing"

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
