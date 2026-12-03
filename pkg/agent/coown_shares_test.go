package agent

import (
	"testing"

	"github.com/I232826/Ratlines/pkg/energy"
	"github.com/I232826/Ratlines/pkg/roles"
)

// The owner's part of a co-owned machine's upkeep is its co-owners', by
// shares, to the cent; they book up to their share of the week.
func TestCoOwnedMoneyAndHours(t *testing.T) {
	u := &Upkeep{CoOwners: func() map[string]float64 { return map[string]float64{"user:a": 0.6, "user:b": 0.4} }}
	st := u.split(energy.Statement{Total: 10.01, Parts: []energy.Part{{Owner: "user:box", Amount: 7.01, Host: true}, {Owner: "user:g", Amount: 3}}})
	got := map[string]float64{}
	sum := 0.0
	for _, p := range st.Parts {
		got[p.Owner] = p.Amount
		sum += p.Amount
	}
	if got["user:box"] != 0 || got["user:a"] != 4.21 || got["user:b"] != 2.8 || got["user:g"] != 3 || int(sum*100+0.5) != 1001 {
		t.Fatal(st.Parts)
	}
	r := CoOwnedResource(roles.Resource{Name: "box", Classes: []roles.Class{{Name: "owner", For: []string{roles.HostOwner}}, {Name: "guests", For: []string{"*"}, WeeklyHours: 5}}},
		map[string]float64{"user:a": 0.75, "user:b": 0.25})
	if len(r.Classes) != 3 || r.Classes[1].Name != "co-owners" || r.Classes[1].HoursFor("user:a") != 126 || r.Classes[1].HoursFor("user:b") != 42 || r.Classes[2].HoursFor("x") != 5 {
		t.Fatal(r.Classes)
	}
}
