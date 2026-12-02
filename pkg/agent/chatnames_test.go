package agent

import (
	"testing"

	"github.com/I232826/Ratlines/pkg/agentapi"
	"github.com/I232826/Ratlines/pkg/cert"
)

// Chat shows people, not devices: one name for all of a person's devices,
// with their number only where two people share it.
func TestChatNamesPeople(t *testing.T) {
	rafe, mara, other := cert.Owner{ID: "user:1", Name: "rafe"}, cert.Owner{ID: "user:2", Name: "mara"}, cert.Owner{ID: "user:3", Name: "Rafe "}
	owners := []cert.Owner{rafe, rafe, mara, {}, {ID: "user:4"}}
	msgs := []agentapi.Message{{Author: "desk"}, {Author: "phone"}, {Author: "laptop"}, {Author: "printer"}, {Author: "x"}}
	by := func(i int) cert.Owner { return owners[i] }
	nameAuthors(msgs, by, "desk", "user:1")
	for i, want := range []string{"rafe", "rafe", "mara", "printer", owners[4].String()} {
		if msgs[i].By != want || msgs[i].Mine != (i < 2) {
			t.Errorf("%s: by %q, mine %v", msgs[i].Author, msgs[i].By, msgs[i].Mine)
		}
	}
	owners[2] = other
	nameAuthors(msgs, by, "printer", "user:2")
	if msgs[0].By != rafe.String() || msgs[2].By != other.String() || msgs[0].By == msgs[2].By {
		t.Errorf("two rafes: %q and %q", msgs[0].By, msgs[2].By)
	}
	if !msgs[3].Mine || msgs[0].Mine {
		t.Error("mine is wrong")
	}
}
