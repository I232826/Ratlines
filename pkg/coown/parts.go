package coown

import (
	"errors"
	"fmt"
	"slices"
)

// Parts of their own. A part is shared like the machine (no Owners: it's
// in everyone's one share), or owned by one or more people, each with what
// they paid for it: then it isn't in the shared value, and what founders
// paid is for the shared parts.
//
// When someone leaves:
//   - a part they own alone: the co-owners decide by majority to make
//     them an offer for it (they may decline) or have them take it out.
//     Taking it is the only thing that can be forced: without a decision
//     in time, or when they decline, they take it.
//   - a part they own with others: their portion is priced like a payout
//     and paid for by the part's other owners.

// PartOwner owns some of a part: Paid is what they paid for it, in cents.
type PartOwner struct {
	Owner string `json:"owner"`
	Paid  int64  `json:"paid"`
}

// Step kinds for a part's deal.
const (
	Accept  = "accept"  // DealEntry: the part's owner takes the offer
	Decline = "decline" // DealEntry: they don't: they take the part
)

// Proposals about a deal.
const (
	BuyPart  = "buy-part"  // an offer for the part (Cents)
	TakePart = "take-part" // its owner takes it out
)

// DealEntry is the part's owner's answer.
type DealEntry struct {
	Deal string `json:"deal"`
}

// Deal is what becomes of a part someone who left owned alone.
type Deal struct {
	ID     string `json:"id"`
	Part   int    `json:"part"` // in State.Parts
	Owner  string `json:"owner"`
	Name   string `json:"name"`
	Opened int64  `json:"opened"`
	// State: open (the co-owners decide), offered (they may accept),
	// bought (they did: a payout for the offer), taken (out of the machine).
	State  string `json:"state"`
	Offer  int64  `json:"offer,omitempty"`
	Payout string `json:"payout,omitempty"`
	Closed int64  `json:"closed,omitempty"`
}

// Shared is whether the part is in everyone's share.
func (p Part) Shared() bool { return len(p.Owners) == 0 }

func (p Part) owns(owner string) int {
	return slices.IndexFunc(p.Owners, func(o PartOwner) bool { return o.Owner == owner })
}

// SharedParts are the parts in the shared value (not those of their own,
// nor those taken out).
func (s *State) SharedParts() []Part {
	var out []Part
	for _, p := range s.Parts {
		if p.Shared() && p.Taken == 0 {
			out = append(out, p)
		}
	}
	return out
}

func checkParts(parts []Part, owners map[string]bool) error {
	for i, p := range parts {
		seen := map[string]bool{}
		var paid int64
		for _, o := range p.Owners {
			if o.Owner == "" || seen[o.Owner] || o.Paid < 0 || !owners[o.Owner] {
				return fmt.Errorf("part %d: each of its owners once, one of the machine's, with what they paid", i+1)
			}
			seen[o.Owner] = true
			paid += o.Paid
		}
		if len(p.Owners) > 0 && paid <= 0 {
			return fmt.Errorf("part %d: someone paid for it", i+1)
		}
		if p.Taken != 0 {
			return fmt.Errorf("part %d is out of the machine", i+1)
		}
	}
	return nil
}

func (s *State) deal(id string) *Deal {
	for _, d := range s.Deals {
		if d.ID == id {
			return d
		}
	}
	return nil
}

// partsOf deals with the parts owner has, as they leave (id: the step).
func (s *State) partsOf(owner, name, id string, now int64) {
	for i := range s.Parts {
		p := &s.Parts[i]
		k := p.owns(owner)
		if k < 0 || p.Taken != 0 {
			continue
		}
		if len(p.Owners) == 1 {
			s.Deals = append(s.Deals, &Deal{ID: fmt.Sprintf("%s:%d", id, i), Part: i, Owner: owner, Name: name, Opened: now, State: "open"})
			continue
		}
		// With others: their portion, priced and paid for by them.
		var total int64
		var payers []PartOwner
		for _, o := range p.Owners {
			total += o.Paid
			if o.Owner != owner {
				payers = append(payers, o)
			}
		}
		part := i
		po := &Payout{ID: fmt.Sprintf("%s:%d", id, i), Owner: owner, Name: name, Why: "part", Opened: now, Basis: p.Owners[k].Paid,
			Total: total, Parts: []Part{*p}, Prices: map[int]map[string]PriceEntry{}, Part: &part, Payers: payers}
		s.Payouts = append(s.Payouts, po)
		if po.Basis == 0 {
			s.fixAt(po, 0, now)
		}
	}
}

// dealStep is the part's owner accepting or declining the offer.
func (s *State) dealStep(kind, by string, e DealEntry, now int64) error {
	d := s.deal(e.Deal)
	switch {
	case d == nil || d.Owner != by:
		return errors.New("that isn't an offer to you")
	case d.State != "offered":
		return errors.New("there's no offer to answer")
	}
	if kind == Decline {
		s.take(d, now)
		return nil
	}
	d.State, d.Closed = "bought", now
	po := &Payout{ID: d.ID, Owner: d.Owner, Name: d.Name, Why: "part bought", Opened: now, Basis: d.Offer, Total: d.Offer,
		Parts: []Part{s.Parts[d.Part]}, Prices: map[int]map[string]PriceEntry{}, Part: &d.Part}
	d.Payout = po.ID
	s.Payouts = append(s.Payouts, po)
	// The group's now: shared like the machine, worth the offer.
	s.Parts[d.Part].Owners = nil
	s.fixAt(po, d.Offer, now)
	return nil
}

// take: the part goes out of the machine with its owner.
func (s *State) take(d *Deal, now int64) {
	d.State, d.Closed = "taken", now
	s.Parts[d.Part].Taken = now
}

// carryDeal is a passed proposal about a deal.
func (s *State) carryDeal(p Proposal, now int64) {
	d := s.deal(p.Deal)
	if d == nil || d.State != "open" {
		return
	}
	if p.What == TakePart {
		s.take(d, now)
		return
	}
	d.State, d.Offer = "offered", p.Cents
}

func (s *State) checkDeal(p Proposal) error {
	d := s.deal(p.Deal)
	switch {
	case d == nil || d.State != "open":
		return errors.New("that part isn't being decided")
	case p.What == BuyPart && p.Cents <= 0:
		return errors.New("what do you offer for it?")
	}
	return nil
}

// cameForPart: a payment for a part came. Bought: who paid has paid into
// the machine. A portion: the payer owns that much more of the part.
func (s *State) cameForPart(p *Payout, f *Payment, last bool) {
	if p.Why == "part bought" {
		if j := member(s.Members, f.Owner); j >= 0 {
			s.Members[j].Basis += f.Cents
		} else if j := member(s.Former, f.Owner); j >= 0 {
			s.Former[j].Basis += f.Cents
		}
		return
	}
	part := &s.Parts[*p.Part]
	k := part.owns(p.Owner)
	if k < 0 {
		return
	}
	var cents int64
	for _, o := range p.From {
		if !o.Done || o == f {
			cents += o.Cents
		}
	}
	move := part.Owners[k].Paid
	if !last && cents > 0 {
		move = mulDiv(move, f.Cents, cents)
	}
	part.Owners[k].Paid -= move
	if j := part.owns(f.Owner); j >= 0 {
		part.Owners[j].Paid += move
	}
	if last {
		part.Owners = slices.Delete(part.Owners, k, k+1)
	}
}

// expireDeals: a deal nobody decided in time is taken.
func (s *State) dueDeals(next func(int64, func()), due *int64) {
	for _, d := range s.Deals {
		if d.State == "open" || d.State == "offered" {
			at := d.Opened + days(VoteDays)
			if d.State == "offered" {
				at = d.Opened + 2*days(VoteDays)
			}
			next(at, func() { s.take(d, *due) })
		}
	}
}
