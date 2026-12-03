package coown

import (
	"testing"
)

// foundParts: a, b, c found a box; the GPU is a's alone, the RAM a's and
// b's, the case shared like the machine.
func (w *world) foundParts() {
	w.t.Helper()
	c := Charter{Title: "gaming box", Neutral: "user:n", Currency: "EUR", Parts: []Part{
		{Kind: "GPU", Spec: "RX 7600, 8 GB", Owners: []PartOwner{{"user:a", 30000}}},
		{Kind: "RAM", Spec: "DDR4, 2 × 8 GB", Owners: []PartOwner{{"user:a", 3000}, {"user:b", 1000}}},
		{Kind: "Case", Spec: "midi tower"},
	}}
	for _, o := range []string{"a", "b", "c"} {
		c.Founders = append(c.Founders, Founder{"user:" + o, o, 10000})
	}
	id := w.do("a", Found, c)
	w.do("b", Sign, map[string]string{"ID": id})
	w.do("c", Sign, map[string]string{"ID": id})
}

func TestPartsOfTheirOwn(t *testing.T) {
	w := newWorld(t)
	bad := Charter{Title: "x", Neutral: "user:n", Founders: []Founder{{"user:a", "a", 1}, {"user:b", "b", 1}, {"user:c", "c", 1}},
		Parts: []Part{{Kind: "GPU", Owners: []PartOwner{{"user:x", 100}}}}}
	w.no("a", Found, bad) // not one of the machine's owners
	w.foundParts()
	if sp := w.s.SharedParts(); len(sp) != 1 || sp[0].Kind != "Case" {
		t.Fatal("only the case is shared:", sp)
	}

	// a leaves: the GPU is theirs alone, the RAM theirs and b's.
	w.do("a", Withdraw, nil)
	share := w.s.Payouts[0]
	if len(share.Parts) != 1 || share.Parts[0].Kind != "Case" {
		t.Fatal("a's share is of the shared parts:", share.Parts)
	}
	if len(w.s.Deals) != 1 || w.s.Deals[0].State != "open" || w.s.Deals[0].Part != 0 {
		t.Fatal("the GPU is to be decided:", w.s.Deals)
	}
	ram := w.s.Payouts[1]
	if ram.Part == nil || *ram.Part != 1 || len(ram.Payers) != 1 || ram.Payers[0].Owner != "user:b" {
		t.Fatal("a's part of the RAM is paid for by b:", ram)
	}
	d := w.s.Deals[0].ID

	// The co-owners offer for the GPU; a takes nothing yet.
	w.no("b", Propose, Proposal{What: BuyPart, Deal: d}) // offering nothing
	p := w.do("b", Propose, Proposal{What: BuyPart, Deal: d, Cents: 20000})
	w.do("c", Vote, Ballot{p, true})
	if w.s.Deals[0].State != "offered" || w.s.Deals[0].Offer != 20000 {
		t.Fatal(w.s.Deals[0])
	}
	w.no("b", Accept, DealEntry{d}) // not b's to take
	w.do("a", Accept, DealEntry{d})
	if !w.s.Parts[0].Shared() || w.s.Deals[0].State != "bought" {
		t.Fatal("bought: the GPU is the group's now", w.s.Parts[0])
	}
	bought := w.s.payout(d)
	if bought == nil || bought.Amount != 20000 || len(bought.From) != 2 {
		t.Fatal("b and c pay the offer:", bought)
	}
	for _, who := range []string{"b", "c"} {
		w.do(who, Pay, PayEntry{Payout: d})
		w.do("a", Confirm, PayEntry{Payout: d, From: "user:" + who})
	}
	if bought.Settled == 0 {
		t.Fatal("paid")
	}
	w.want(map[string]int64{"b": 20000, "c": 20000}) // what they paid in is their share

	// a's part of the RAM: priced, b pays, b owns it.
	for _, who := range []string{"a", "b", "c"} {
		w.do(who, Price, PriceEntry{Payout: ram.ID, Part: 0, Cents: 6000})
	}
	if ram.Amount != 4500 || len(ram.From) != 1 || ram.From[0].Owner != "user:b" {
		t.Fatal("3/4 of 6000, from b:", ram)
	}
	w.do("b", Pay, PayEntry{Payout: ram.ID})
	w.do("a", Confirm, PayEntry{Payout: ram.ID, From: "user:b"})
	if o := w.s.Parts[1].Owners; len(o) != 1 || o[0].Owner != "user:b" || o[0].Paid != 4000 {
		t.Fatal("the RAM is b's now:", o)
	}
	w.replays()
}

func TestPartTaken(t *testing.T) {
	// Declined: a takes it.
	w := newWorld(t)
	w.foundParts()
	w.do("a", Withdraw, nil)
	d := w.s.Deals[0].ID
	p := w.do("b", Propose, Proposal{What: BuyPart, Deal: d, Cents: 100})
	w.do("c", Vote, Ballot{p, true})
	w.do("a", Decline, DealEntry{d})
	if w.s.Deals[0].State != "taken" || w.s.Parts[0].Taken == 0 {
		t.Fatal("declined: taken out", w.s.Deals[0])
	}
	w.no("a", Accept, DealEntry{d})
	w.replays()

	// Decided: taken.
	w = newWorld(t)
	w.foundParts()
	w.do("a", Withdraw, nil)
	d = w.s.Deals[0].ID
	p = w.do("b", Propose, Proposal{What: TakePart, Deal: d})
	w.do("c", Vote, Ballot{p, true})
	if w.s.Deals[0].State != "taken" {
		t.Fatal("they take it")
	}
	w.replays()

	// Nobody decides: taken, the only thing that can be forced.
	w = newWorld(t)
	w.foundParts()
	w.do("b", Propose, Proposal{What: Remove, Owner: "user:a"}) // removed, not withdrawn
	w.do("c", Vote, Ballot{w.s.Proposals[0].ID, true})
	if len(w.s.Deals) != 1 {
		t.Fatal("removed: the GPU is decided too")
	}
	w.later(VoteDays + 1)
	if w.s.Deals[0].State != "taken" || w.s.Parts[0].Taken == 0 {
		t.Fatal("nothing decided in time: taken", w.s.Deals[0])
	}
	if len(w.s.SharedParts()) != 1 {
		t.Fatal("a taken part isn't shared")
	}
	w.replays()
}
