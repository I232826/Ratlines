package coord

import (
	"encoding/json"
	"testing"
	"time"

	"ratlines/pkg/energy"
	"ratlines/pkg/roles"
)

func TestPrepaidCredits(t *testing.T) {
	an, _, _ := lostNet(t)
	month := time.Now().UTC().Format("2006-01")
	an.srv.mu.Lock()
	an.srv.upkeep = map[string]energy.Statement{"pc": {Month: month, KWh: 10, Energy: 5, Wear: 1, Total: 6, Currency: "EUR",
		Parts: []energy.Part{{Owner: "login:rafe", Amount: 3, Host: true}, {Owner: "login:eve", Amount: 3}}}}
	an.srv.mu.Unlock()

	wantStatus(t, "credits off: nothing to charge", an.as("pc", "POST", "/v1/credits/charge", nil), 409)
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
