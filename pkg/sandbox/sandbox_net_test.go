package sandbox

import (
	"slices"
	"testing"
)

// The owner's own line only when asked for; a guest's way out wins;
// nothing at all by default.
func TestNetworkChoice(t *testing.T) {
	has := func(s Spec, want string) bool { return slices.Contains(RunArgs(s, nil), want) }
	if !has(Spec{ID: "a", Image: "i"}, "--network=none") {
		t.Fatal("a sandbox has network by default")
	}
	if !has(Spec{ID: "a", Image: "i", HostLine: true}, "--network=pasta:--no-map-gw") {
		t.Fatal("the owner's session has no internet")
	}
	if !has(Spec{ID: "a", Image: "i", HostLine: true, NetNS: "/run/netns/x"}, "--network=ns:/run/netns/x") {
		t.Fatal("a guest's way out didn't win")
	}
}
