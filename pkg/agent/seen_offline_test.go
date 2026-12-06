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

// A new device learns from the owner's others of machines that are off;
// the later sighting wins, and what the owner took out stays out.
func TestSeenLearn(t *testing.T) {
	dir := t.TempDir()
	now := time.Now()
	b := &SeenBook{N: &node.Node{}, Path: dir + "/seen.json", got: map[string]SeenDevice{
		"vox": {Name: "vox", PublicKey: "k1", LastSeen: now.Add(-time.Hour)},
	}, forgot: map[string]time.Time{}}
	b.Learn(map[string]SeenDevice{
		"infectio": {Name: "infectio", PublicKey: "k2", OwnerName: "rafe", LastSeen: now.Add(-24 * time.Hour)},
		"vox":      {Name: "vox", PublicKey: "k1", LastSeen: now.Add(-2 * time.Hour)},
		"liar":     {Name: "other", PublicKey: "k3"},
	})
	all := b.All()
	if all["infectio"].OwnerName != "rafe" || !all["vox"].LastSeen.Equal(now.Add(-time.Hour)) || len(all) != 2 {
		t.Fatal(all)
	}
	if err := b.Forget("infectio"); err != nil {
		t.Fatal(err)
	}
	b.Learn(map[string]SeenDevice{"infectio": {Name: "infectio", PublicKey: "k2", LastSeen: now.Add(-24 * time.Hour)}})
	if _, back := b.All()["infectio"]; back {
		t.Fatal("forgotten, but back with old news")
	}
	again := &SeenBook{N: &node.Node{}, Path: dir + "/seen.json"} // from disk
	again.Learn(map[string]SeenDevice{"infectio": {Name: "infectio", PublicKey: "k2", LastSeen: now.Add(-24 * time.Hour)}})
	if _, back := again.All()["infectio"]; back {
		t.Fatal("forgotten (on disk), but back")
	}
	again.Learn(map[string]SeenDevice{"infectio": {Name: "infectio", PublicKey: "k2", LastSeen: time.Now()}})
	if _, back := again.All()["infectio"]; !back {
		t.Fatal("seen again since: should be back")
	}
}
