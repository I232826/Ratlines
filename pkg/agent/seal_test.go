package agent

import (
	"testing"
	"time"

	"github.com/I232826/Ratlines/pkg/coown"
)

func TestSealAlerts(t *testing.T) {
	now := time.Now()
	s := &coown.State{Active: true, Members: []coown.Member{{Owner: "a"}, {Owner: "b"}},
		Seal: &coown.Seal{Silent: 24, Broken: []coown.Break{{What: "keys opened", Cause: "b"}, {What: "program changed"}}}}
	what := func(me, bad string, seen time.Time) (out []string) {
		for _, a := range sealAlerts("box", s, me, bad, now, seen, now) {
			out = append(out, a.What)
		}
		return out
	}
	if l := what("a", "", now); len(l) != 2 {
		t.Fatal(l)
	}
	// Who caused it isn't told that; what nobody is known for, everyone is.
	if l := what("b", "", now); len(l) != 1 || l[0] != "program changed" {
		t.Fatal(l)
	}
	if l := what("x", "", now); l != nil {
		t.Fatal("a stranger is told", l)
	}
	if l := what("a", "the fuse is blown", now); len(l) != 2 { // that's these breaks
		t.Fatal(l)
	}
	if l := what("a", "it booted something else", now); len(l) != 3 {
		t.Fatal(l)
	}
	if l := what("b", "", now.Add(-25*time.Hour)); len(l) != 2 {
		t.Fatal("silence isn't told", l)
	}
	s.Seal.Broken = nil
	if l := what("a", "the fuse is blown", now); len(l) != 1 { // hidden from the list
		t.Fatal(l)
	}
}
