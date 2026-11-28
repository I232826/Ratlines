package coord

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/I232826/Ratlines/pkg/energy"
	"github.com/I232826/Ratlines/pkg/roles"
)

func TestPrepaidCredits(t *testing.T) {
	an, _, _ := lostNet(t)
	month := time.Now().UTC().Format("2006-01")
	an.srv.mu.Lock()
	an.srv.upkeep = map[string]energy.Statement{"pc": {Month: month, KWh: 10, Energy: 5, Wear: 1, Total: 6, Currency: "EUR",
		Parts: []energy.Part{{Owner: "login:rafe", Amount: 3, Host: true}, {Owner: "login:eve", Amount: 3}}}}
	an.srv.mu.Unlock()

	var none []Credit
	json.NewDecoder(an.as("pc", "POST", "/v1/credits/charge", nil).Body).Decode(&none)
	if len(none) != 0 {
		t.Fatalf("credits off: charged %+v", none)
	}
	an.srv.net.Policy.Profile.Preset = "community"
	an.srv.net.Policy.Profile.MaxKWhPrice = 0.30

	wantStatus(t, "eve can't top herself up", an.as("eve-pc", "POST", "/v1/credits/topup", map[string]any{"guest": "login:eve", "amount": 100}), 403)
	wantStatus(t, "pc records eve's top-up", an.as("pc", "POST", "/v1/credits/topup", map[string]any{"guest": "login:eve", "amount": 5, "note": "cash"}), 200)

	var made []Credit
	json.NewDecoder(an.as("pc", "POST", "/v1/credits/charge", nil).Body).Decode(&made)
	// eve's 3 of 6, with energy at the 0.30 ceiling (6 - 5 + 3 = 4): 2.00.
	if len(made) != 1 || made[0].Guest != "login:eve" || made[0].Cents != 200 || made[0].State != "pending" {
		t.Fatalf("charge: %+v", made)
	}
	made = nil
	json.NewDecoder(an.as("pc", "POST", "/v1/credits/charge", nil).Body).Decode(&made)
	if len(made) != 0 {
		t.Fatalf("charged twice: %+v", made)
	}
	balance := func(dev string) Balance {
		var v struct{ Balances []Balance }
		json.NewDecoder(an.as(dev, "GET", "/v1/credits", nil).Body).Decode(&v)
		if len(v.Balances) != 1 {
			t.Fatalf("balances seen by %s: %+v", dev, v.Balances)
		}
		return v.Balances[0]
	}
	if b := balance("eve-pc"); b.Cents != 500 || b.Pending != 200 {
		t.Fatalf("before accepting: %+v", b)
	}
	wantStatus(t, "the host can't accept for eve", an.as("laptop", "POST", "/v1/credits/"+made0(t, an)+"/accept", nil), 404)
	wantStatus(t, "eve accepts", an.as("eve-pc", "POST", "/v1/credits/"+made0(t, an)+"/accept", nil), 204)
	if b := balance("pc"); b.Cents != 300 || b.Pending != 0 {
		t.Fatalf("after accepting: %+v", b)
	}
}

func made0(t *testing.T, an *authNet) string {
	for _, c := range an.srv.net.Credits {
		if c.Kind == "charge" {
			return c.ID
		}
	}
	t.Fatal("no charge")
	return ""
}

func TestMachineSharesItself(t *testing.T) {
	s := NewServer(testNetwork(), "", "")
	spec := &roles.PlaySpec{Image: "localhost/ratlines-play:0"}
	res := roles.Resource{Name: "pc-play", Device: "srv", Play: spec, Classes: []roles.Class{{Name: "owner", For: []string{roles.HostOwner}}, {Name: "guests", For: []string{"*"}}}}
	s.mu.Lock()
	changed := s.mergeOffers("pc", Offers{Resources: []roles.Resource{res}})
	s.mu.Unlock()
	r, ok := s.net.Policy.Resource("pc-play")
	if !changed || !ok || r.Device != "pc" || r.OfferedBy != "pc" {
		t.Fatalf("a machine shares only itself: %v %+v", changed, r)
	}
	// Another machine's announcement leaves it alone; its own can take it away.
	s.mu.Lock()
	s.mergeOffers("srv", Offers{})
	s.mu.Unlock()
	if _, ok := s.net.Policy.Resource("pc-play"); !ok {
		t.Fatal("removed by another machine")
	}
	s.mu.Lock()
	s.mergeOffers("pc", Offers{})
	s.mu.Unlock()
	if _, ok := s.net.Policy.Resource("pc-play"); ok {
		t.Fatal("still shared after its machine stopped")
	}
}

func TestTakingTurns(t *testing.T) {
	an, _, _ := lostNet(t)
	s := an.srv
	spec := &roles.PlaySpec{Image: "i"}
	s.mu.Lock()
	s.mergeOffers("eve-pc", Offers{Resources: []roles.Resource{{Name: "game", Play: spec, TurnMinutes: 120, IdleReleaseMinutes: -1,
		Classes: []roles.Class{{Name: "owner", For: []string{roles.HostOwner}}, {Name: "guests", For: []string{"*"}}}}}})
	s.mu.Unlock()
	holder := func() string { h, _ := s.net.Policy.HoldOf("game"); return h.Owner }

	wantStatus(t, "longer than a turn", an.as("pc", "POST", "/v1/bookings", map[string]any{"resource": "game", "minutes": 180}), 400)
	wantStatus(t, "rafe gets in line", an.as("pc", "POST", "/v1/bookings", map[string]any{"resource": "game", "line": true}), 200)
	if holder() != "login:rafe" {
		t.Fatalf("free machine: the first in line gets it, holder %q", holder())
	}
	// Getting in line and leaving it again.
	wantStatus(t, "join", an.as("phone", "POST", "/v1/bookings", map[string]any{"resource": "game", "line": true}), 200)
	wantStatus(t, "in line once", an.as("laptop", "POST", "/v1/bookings", map[string]any{"resource": "game", "line": true}), 409)
	wantStatus(t, "leave", an.as("phone", "DELETE", "/v1/bookings/line:game", nil), 204)
	if len(s.net.Line) != 0 {
		t.Fatalf("line: %+v", s.net.Line)
	}
	wantStatus(t, "rafe lines up again for later", an.as("laptop", "POST", "/v1/bookings", map[string]any{"resource": "game", "line": true}), 200)
	// Two hours on: rafe's turn is over, and the line serves the next: rafe again (nobody else waits).
	later := time.Now().Add(121 * time.Minute)
	s.RefreshHolds(later)
	if h, _ := s.net.Policy.HoldOf("game"); h.Owner != "login:rafe" || h.Since.Before(later.Add(-time.Second)) {
		t.Fatalf("second turn: %+v", h)
	}
	// While someone else waits, a booking right after one's own turn is refused.
	s.mu.Lock()
	s.net.Line = append(s.net.Line, LineEntry{Resource: "game", Owner: "login:eve", Class: "guests", Since: later})
	s.mu.Unlock()
	if _, st, _ := s.book(&principal{device: "pc"}, "game", later.Add(125*time.Minute), 60, later); st != 409 {
		t.Fatalf("back to back: %d", st)
	}
	if _, st, msg := s.book(&principal{device: "pc"}, "game", later.Add(245*time.Minute), 60, later); st != 200 {
		t.Fatalf("a turn later: %d %s", st, msg)
	}
}

func TestNoGapsWhileNobodyElseWants(t *testing.T) {
	an, _, _ := lostNet(t)
	s := an.srv
	s.mu.Lock()
	s.mergeOffers("eve-pc", Offers{Resources: []roles.Resource{{Name: "game", Play: &roles.PlaySpec{Image: "i"}, TurnMinutes: 120, IdleReleaseMinutes: -1,
		Classes: []roles.Class{{Name: "owner", For: []string{roles.HostOwner}}, {Name: "guests", For: []string{"*"}}}}}})
	s.mu.Unlock()
	wantStatus(t, "rafe gets in line", an.as("pc", "POST", "/v1/bookings", map[string]any{"resource": "game", "line": true}), 200)
	start := time.Now()
	// Nobody else wants it: near the end of each turn it simply goes on.
	for _, at := range []time.Duration{119, 239, 359} {
		s.RefreshHolds(start.Add(at * time.Minute))
		if h, _ := s.net.Policy.HoldOf("game"); h.Owner != "login:rafe" || !h.Until.After(start.Add((at+60)*time.Minute)) {
			t.Fatalf("at %d min: %+v", at, h)
		}
	}
	// Back-to-back bookings are fine while nobody else waits.
	if _, st, msg := s.book(&principal{device: "laptop"}, "game", start.Add(500*time.Minute), 60, start.Add(400*time.Minute)); st != 200 {
		t.Fatalf("back to back with nobody waiting: %d %s", st, msg)
	}
	// Someone gets in line: the current turn ends at its end, not later.
	s.mu.Lock()
	s.net.Line = append(s.net.Line, LineEntry{Resource: "game", Owner: "login:eve", Class: "guests", Since: start})
	s.mu.Unlock()
	h, _ := s.net.Policy.HoldOf("game")
	s.RefreshHolds(h.Until.Add(-time.Minute))
	if h2, _ := s.net.Policy.HoldOf("game"); !h2.Until.Equal(h.Until) {
		t.Fatalf("extended although eve waits: %v → %v", h.Until, h2.Until)
	}
	s.RefreshHolds(h.Until.Add(time.Second))
	if h3, _ := s.net.Policy.HoldOf("game"); h3.Owner != "login:eve" {
		t.Fatalf("eve's turn: %+v", h3)
	}
}

func TestPaidPlay(t *testing.T) {
	an, _, _ := lostNet(t)
	s := an.srv
	now := time.Now()
	s.mu.Lock()
	// rafe's pc, 2.00 an hour for others, lent 18:00–23:00 UTC every day.
	s.mergeOffers("pc", Offers{Resources: []roles.Resource{{Name: "game", Play: &roles.PlaySpec{Image: "i"}, IdleReleaseMinutes: -1,
		PricePerHour: 2, Currency: "EUR", Open: []roles.Window{{From: "18:00", Until: "23:00"}},
		Classes: []roles.Class{{Name: "owner", For: []string{roles.HostOwner}}, {Name: "guests", For: []string{"*"}}}}}})
	s.mu.Unlock()
	day := time.Date(now.Year(), now.Month(), now.Day(), 0, 0, 0, 0, time.UTC).AddDate(0, 0, 1)
	if day.Month() != now.UTC().Month() {
		day = day.AddDate(0, 0, -2) // stay in this month
	}
	at := func(h, m int) time.Time { return day.Add(time.Duration(h)*time.Hour + time.Duration(m)*time.Minute) }

	book := func(dev string, from time.Time, minutes int, asOf time.Time) (int, string) {
		s.mu.Lock()
		defer s.mu.Unlock()
		_, st, msg := s.book(&principal{device: dev}, "game", from, minutes, asOf)
		return st, msg
	}
	if st, msg := book("eve-pc", at(19, 0), 60, at(12, 0)); st != 409 || !strings.Contains(msg, "credit") {
		t.Fatalf("no credit: %d %s", st, msg)
	}
	if st, _ := book("pc", at(9, 0), 60, at(8, 0)); st != 200 {
		t.Fatalf("its owner books any time, free: %d", st)
	}
	wantStatus(t, "pc records eve's 5.00", an.as("pc", "POST", "/v1/credits/topup", map[string]any{"guest": "login:eve", "amount": 5}), 200)
	if st, msg := book("eve-pc", at(16, 0), 60, at(12, 0)); st != 409 || !strings.Contains(msg, "hours") {
		t.Fatalf("outside the hours: %d %s", st, msg)
	}
	if st, msg := book("eve-pc", at(22, 30), 60, at(12, 0)); st != 409 || !strings.Contains(msg, "hours") {
		t.Fatalf("past closing: %d %s", st, msg)
	}
	if st, msg := book("eve-pc", at(19, 0), 180, at(12, 0)); st != 409 || !strings.Contains(msg, "credit") {
		t.Fatalf("3 h for 5.00 at 2.00: %d %s", st, msg)
	}
	if st, msg := book("eve-pc", at(19, 0), 120, at(12, 0)); st != 200 {
		t.Fatalf("2 h for 4.00: %d %s", st, msg)
	}
	if st, msg := book("eve-pc", at(21, 30), 60, at(12, 0)); st != 409 || !strings.Contains(msg, "credit") {
		t.Fatalf("1.00 left isn't an hour: %d %s", st, msg)
	}
	// After 90 minutes of play: 3.00 is charged, no more.
	s.mu.Lock()
	made := s.chargePlay("pc", "login:rafe", at(20, 30))
	s.mu.Unlock()
	if len(made) != 1 || made[0].Cents != 300 || made[0].Guest != "login:eve" || made[0].Note != "play:game" {
		t.Fatalf("charge after 90 min: %+v", made)
	}
	s.mu.Lock()
	again := s.chargePlay("pc", "login:rafe", at(20, 30))
	s.mu.Unlock()
	if len(again) != 0 {
		t.Fatalf("charged twice: %+v", again)
	}
	// The owner's own time is never charged.
	for _, c := range s.net.Credits {
		if c.Kind == "charge" && c.Guest == "login:rafe" {
			t.Fatalf("charged the owner: %+v", c)
		}
	}
}
