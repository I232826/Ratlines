package coord

import (
	"net/http"
	"testing"
	"time"

	"github.com/I232826/Ratlines/pkg/roles"
)

// A gaming PC three friends bought together, offered to members when idle.
func gamingNet() Network {
	return Network{
		Policy: roles.Policy{
			Roles: []roles.Role{{Name: "member"}, {Name: "gamepc"}},
			Netshares: []roles.Netshare{
				{Name: "sunshine", Via: "rig", Kind: roles.SharePort, Target: "192.168.1.50", Ports: []string{"47984-48010"}},
			},
			Resources: []roles.Resource{{
				Name: "rig", Device: "rig", Shares: []string{"sunshine"},
				Classes: []roles.Class{
					{Name: "co-owners", For: []string{"user:anna", "user:ben", "user:cem"}},
					{Name: "members", For: []string{"member"}, WeeklyHours: 3},
				},
				Volunteer: true, IdleReleaseMinutes: 20,
			}},
		},
		Devices: []Device{
			{Name: "rig", Roles: []string{"gamepc"}, Owner: "user:anna", MeshIP: "10.44.0.1"},
			{Name: "anna-laptop", Roles: []string{"member"}, Owner: "user:anna", MeshIP: "10.44.0.2"},
			{Name: "ben-pc", Roles: []string{"member"}, Owner: "user:ben", MeshIP: "10.44.0.3"},
			{Name: "dora-pc", Roles: []string{"member"}, Owner: "user:dora", MeshIP: "10.44.0.4"},
			{Name: "eve-pc", Roles: []string{}, Owner: "user:eve", MeshIP: "10.44.0.5"},
		},
	}
}

func TestBookingAndHolds(t *testing.T) {
	n := gamingNet()
	if err := n.Policy.Validate(); err != nil {
		t.Fatal(err)
	}
	s := NewServer(n, "", "")
	now := time.Date(2026, 11, 18, 18, 0, 0, 0, time.UTC)
	as := func(d string) *principal { return &principal{device: d} }
	book := func(d string, from time.Time, min int) (roles.Booking, int, string) {
		s.mu.Lock()
		defer s.mu.Unlock()
		return s.book(as(d), "rig", from, min, now)
	}
	usable := func(d string) bool {
		dev, _ := s.net.Device(d)
		sh, _ := s.net.Policy.Share("sunshine")
		return s.net.Policy.ShareUsable(sh, dev.Member(), "user:anna")
	}

	// Not in any class.
	if _, st, _ := book("eve-pc", now, 60); st != http.StatusForbidden {
		t.Fatalf("eve booked: %d", st)
	}
	// Volunteer mode, not offered: members can't take it now.
	if _, st, _ := book("dora-pc", now, 60); st != http.StatusConflict {
		t.Fatalf("dora booked an unoffered rig: %d", st)
	}
	// Anna offers it; Dora (member) takes it.
	s.mu.Lock()
	s.presence["rig"] = Presence{Offer: true}
	s.mu.Unlock()
	b, st, msg := book("dora-pc", now, 60)
	if st != http.StatusOK || b.Class != "members" {
		t.Fatalf("dora: %d %s", st, msg)
	}
	if !usable("dora-pc") || usable("ben-pc") || usable("anna-laptop") {
		t.Fatal("only dora may use the share")
	}
	// Ben (co-owner) books now: Dora gets 10 minutes' notice.
	bb, st, msg := book("ben-pc", now, 120)
	if st != http.StatusOK || !bb.From.Equal(now.Add(10*time.Minute)) {
		t.Fatalf("ben: %d %s %v", st, msg, bb.From)
	}
	h, _ := s.net.Policy.HoldOf("rig")
	if h.Owner != "user:dora" || !h.Until.Equal(now.Add(10*time.Minute)) {
		t.Fatalf("dora's hold should end when ben's starts: %+v", h)
	}
	// Anna can't book over Ben (same class).
	if _, st, _ := book("anna-laptop", now.Add(30*time.Minute), 30); st != http.StatusConflict {
		t.Fatalf("anna overlapped ben: %d", st)
	}
	// Ten minutes later Ben holds it (traffic keeps him from idling).
	now = now.Add(10 * time.Minute)
	s.mu.Lock()
	s.activity["10.44.0.3"] = now
	s.refreshHolds(now)
	s.mu.Unlock()
	if !usable("ben-pc") || usable("dora-pc") {
		t.Fatal("ben should hold it now")
	}
	// Ben goes quiet for 20 minutes: released.
	now = now.Add(21 * time.Minute)
	s.mu.Lock()
	s.refreshHolds(now)
	s.mu.Unlock()
	if _, held := s.net.Policy.HoldOf("rig"); held {
		t.Fatal("idle session not released")
	}
	// Weekly hours: Dora had 10 min; 3 h cap.
	if _, st, _ := book("dora-pc", now, 180); st != http.StatusConflict {
		t.Fatalf("over the weekly cap: %d", st)
	}
	if _, st, msg := book("dora-pc", now, 120); st != http.StatusOK {
		t.Fatalf("within the cap: %d %s", st, msg)
	}
	// Anna sits down at the rig: presence blocks remote use, and in
	// volunteer mode her return ends members' sessions.
	s.mu.Lock()
	s.presence["rig"] = Presence{Offer: true, LastInput: now}
	s.refreshHolds(now)
	s.mu.Unlock()
	if _, held := s.net.Policy.HoldOf("rig"); held || usable("dora-pc") {
		t.Fatal("presence should block")
	}
	for _, bk := range s.net.Bookings {
		if bk.Owner == "user:dora" && bk.Ended == nil {
			t.Fatalf("dora's booking survived the owner's return: %+v", bk)
		}
	}
	// Holds reach devices through the filtered network.
	s.mu.Lock()
	s.presence["rig"] = Presence{Offer: true}
	s.mu.Unlock()
	if _, st, msg := book("anna-laptop", now, 60); st != http.StatusOK {
		t.Fatalf("anna: %d %s", st, msg)
	}
	f := FilterFor(s.net, "ben-pc")
	if len(f.Bookings) != 0 || len(f.Policy.Holds) != 1 || f.Policy.Holds[0].Owner != "user:anna" {
		t.Fatalf("filtered: %+v %+v", f.Bookings, f.Policy.Holds)
	}
	// Anna's tunnel to the rig exists only while she holds it.
	rig, _ := s.net.Device("rig")
	anna, _ := s.net.Device("anna-laptop")
	ben, _ := s.net.Device("ben-pc")
	if !CanShareTunnel(s.net.Policy, anna, rig) || CanShareTunnel(s.net.Policy, ben, rig) {
		t.Fatal("tunnels should follow the hold")
	}
}

func TestResourceValidation(t *testing.T) {
	n := gamingNet()
	n.Policy.Handouts = []roles.Handout{{Name: "tv", Share: "sunshine", PublicKey: "x", Address: "10.44.192.1"}}
	if err := n.Policy.Validate(); err == nil {
		t.Fatal("handout of an exclusive share accepted")
	}
	n = gamingNet()
	n.Policy.Resources[0].Classes[0].For = []string{"nobody"}
	if err := n.Policy.Validate(); err == nil {
		t.Fatal("unknown class member accepted")
	}
}

func TestOffersAndGrants(t *testing.T) {
	n := gamingNet()
	n.Policy.Resources = nil
	n.Policy.Netshares = nil
	s := NewServer(n, "", "")
	offer := roles.Netshare{Name: "jelly", Via: "rig", Kind: roles.SharePort, Target: "192.168.1.20", Ports: []string{"8096/tcp"}}
	grant := roles.Grant{ID: "g1", Share: "jelly", To: []string{"user:dora"}, QuotaMB: 10}
	s.mu.Lock()
	// A machine can't offer what another forwards.
	if s.mergeOffers("ben-pc", Offers{Netshares: []roles.Netshare{offer}}) {
		t.Fatal("ben offered the rig's share")
	}
	if !s.mergeOffers("rig", Offers{Netshares: []roles.Netshare{offer}, Grants: []roles.Grant{grant}}) {
		t.Fatal("rig's offer refused")
	}
	s.mu.Unlock()
	sh, _ := s.net.Policy.Share("jelly")
	usable := func(p roles.Policy, d string) bool {
		dev, _ := s.net.Device(d)
		return p.ShareUsable(sh, dev.Member(), "user:anna")
	}
	if !usable(s.net.Policy, "dora-pc") || usable(s.net.Policy, "ben-pc") {
		t.Fatal("the grant should let dora in, and only dora")
	}
	// A grant nobody but the machine could issue: ignored.
	p := s.net.Policy
	p.Grants = append(p.Grants, roles.Grant{ID: "x", Share: "jelly", To: []string{"*"}, IssuedBy: "ben-pc"})
	if usable(p, "ben-pc") {
		t.Fatal("a grant from another device was honoured")
	}
	// Over quota, expired.
	p = s.net.Policy
	p.Grants = []roles.Grant{grant}
	p.Grants[0].IssuedBy, p.Grants[0].Exhausted = "rig", []string{"user:dora"}
	if usable(p, "dora-pc") {
		t.Fatal("over quota, still in")
	}
	p.Grants[0].Exhausted, p.Grants[0].Expires = nil, time.Now().Add(-time.Minute)
	if usable(p, "dora-pc") {
		t.Fatal("expired, still in")
	}
	// Withdrawing the offer removes share and grants.
	s.mu.Lock()
	s.mergeOffers("rig", Offers{})
	s.mu.Unlock()
	if _, ok := s.net.Policy.Share("jelly"); ok || len(s.net.Policy.Grants) != 0 {
		t.Fatal("withdrawn offer still there")
	}
}

// Someone at the machine keeps it from everyone but its owner: the
// owner's own booking starts all the same; a co-owner's or a member's
// waits.
func TestPresenceDoesntBlockTheOwner(t *testing.T) {
	n := gamingNet()
	s := NewServer(n, "", "")
	now := time.Date(2026, 11, 18, 18, 0, 0, 0, time.UTC)
	s.presence["rig"] = Presence{Offer: true, LastInput: now}
	s.activity["10.44.0.2"], s.activity["10.44.0.3"] = now, now
	s.mu.Lock()
	_, st, msg := s.book(&principal{device: "ben-pc"}, "rig", now, 60, now)
	s.refreshHolds(now)
	s.mu.Unlock()
	if st != http.StatusOK {
		t.Fatalf("ben: %d %s", st, msg)
	}
	if _, held := s.net.Policy.HoldOf("rig"); held {
		t.Fatal("a co-owner took the machine from whoever is at it")
	}
	// Anna (the rig's owner) books later, after Ben's ends.
	s.mu.Lock()
	for i := range s.net.Bookings {
		s.endBooking(i, now, "test")
	}
	_, st, msg = s.book(&principal{device: "anna-laptop"}, "rig", now, 60, now)
	s.refreshHolds(now)
	s.mu.Unlock()
	if st != http.StatusOK {
		t.Fatalf("anna: %d %s", st, msg)
	}
	if h, held := s.net.Policy.HoldOf("rig"); !held || h.Owner != "user:anna" {
		t.Fatalf("the owner's booking didn't start while someone is at it: %+v %v", h, held)
	}
}
