package agent

import (
	"strings"
	"testing"
	"time"

	"github.com/I232826/Ratlines/pkg/node"
)

// A machine that's switched off is offline, not "not yours".
func TestNotThere(t *testing.T) {
	old := seenBook
	defer func() { seenBook = old }()
	seenBook = &SeenBook{got: map[string]SeenDevice{
		"vox": {Name: "vox", Owner: "user:rafe", LastSeen: time.Now().Add(-3 * time.Minute)},
	}}
	if err := notThere("vox", "user:rafe", "vox isn't one of your machines"); !strings.Contains(err.Error(), "vox is offline (last seen 3 min ago)") {
		t.Fatalf("got %v", err)
	}
	if err := notThere("vox", "user:mara", "vox isn't one of your machines"); err.Error() != "vox isn't one of your machines" {
		t.Fatalf("someone else's machine: %v", err)
	}
	if err := notThere("ghost", "", "no device \"ghost\""); err.Error() != "no device \"ghost\"" {
		t.Fatalf("unknown: %v", err)
	}
}

// Someone whose devices are all off is listed as a person still.
func TestOwnerNamesOff(t *testing.T) {
	old := seenBook
	defer func() { seenBook = old }()
	seenBook = &SeenBook{got: map[string]SeenDevice{
		"laptop": {Name: "laptop", Owner: "user:mara", OwnerName: "mara"},
		"thing":  {Name: "thing"},
	}}
	l := OwnerNames(&node.Node{})
	if len(l) != 1 || !strings.HasPrefix(l["user:mara"], "mara #") {
		t.Fatal(l)
	}
}
