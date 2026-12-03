// Package coown is true co-ownership of a machine: several people own it
// together, decide together, and can leave with their share paid out. It
// is only the rules: what a list of signed steps (Entry, in the machine's
// order) adds up to. The machine keeps the list, checks each step against
// the rules before it takes it, and acts on what was decided (pkg/agent).
//
// Votes count people; shares count money. A share is what its holder paid
// in. Nobody is above the others.
package coown

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/I232826/Ratlines/pkg/cert"
)

// How long things may take.
const (
	VoteDays    = 14 // a proposal is open
	PriceDays   = 14 // prices for a payout come in (at least two people's)
	ConfirmDays = 30 // a payment entered counts unless it's objected to
	PayDays     = 90 // the others pay; then the machine is to be sold
)

// Step kinds.
const (
	Found    = "found"    // Charter: who owns it, what they paid
	Sign     = "sign"     // a founder, or someone added, agrees
	Propose  = "propose"  // Proposal
	Vote     = "vote"     // Ballot
	Withdraw = "withdraw" // leave; the share is paid out
	Price    = "price"    // PriceEntry, for a payout
	Pay      = "pay"      // PayEntry: the payer says it's paid
	Confirm  = "confirm"  // PayEntry: the receiver says it came
	Object   = "object"   // PayEntry: the receiver says it didn't
	Rule     = "rule"     // Ruling, by the neutral person
	CutOff   = "cutoff"   // stolen: any co-owner, at once

	// The machine's own steps, about its seal (seal.go).
	Sealed  = "sealed"  // SealedEntry: as decided
	Broken  = "broken"  // BrokenEntry: for good, until sealed anew
	Changed = "changed" // ChangedEntry: in planned work
)

// What a proposal may be about.
const (
	Do       = "do"       // a change on the machine (Action)
	Uncut    = "uncut"    // lift a cut-off
	Remove   = "remove"   // a co-owner
	Add      = "add"      // a co-owner
	Upgrade  = "upgrade"  // someone pays for a part: shares change
	SetParts = "parts"    // the list of parts
	Neutral  = "neutral"  // who settles payouts that are disputed
	Sell     = "sell"     // recorded: it's sold
	Wipe     = "wipe"     // everything on it
	Dissolve = "dissolve" // the group
	Give     = "give"     // the machine, to one of them: their own device again
	SealIt   = "seal"     // seal the machine as it is now
	Service  = "service"  // planned work: what changes in it doesn't break the seal
)

// Op is one step, signed by a co-owner's device.
type Op struct {
	Machine string           `json:"machine"` // the machine's WireGuard key: a step is for one machine
	Kind    string           `json:"kind"`
	Body    json.RawMessage  `json:"body,omitempty"`
	At      int64            `json:"at"` // unix ms, the signer's clock
	Cert    cert.Certificate `json:"cert"`
	Sig     string           `json:"sig"`
}

func (o Op) payload() []byte {
	o.Sig = ""
	b, _ := json.Marshal(o)
	return append([]byte("ratlines-coown\x00"), b...)
}

// ID names the step.
func (o Op) ID() string {
	h := sha256.Sum256(o.payload())
	return hex.EncodeToString(h[:12])
}

// By is the person whose device signed it.
func (o Op) By() string { return o.Cert.Owner }

// NewOp signs a step.
func NewOp(machine, kind string, body any, at time.Time, c cert.Certificate, signer *cert.SigningIdentity) (Op, error) {
	o := Op{Machine: machine, Kind: kind, At: at.UnixMilli(), Cert: c}
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return o, err
		}
		o.Body = b
	}
	o.Sig = hex.EncodeToString(ed25519.Sign(signer.Private, o.payload()))
	return o, nil
}

// Verify checks the signature (the certificate itself is checked by whoever
// takes the step, with the network's anchors).
func (o Op) Verify() error {
	k, err := cert.ParsePublicKey(o.Cert.SigningKey)
	if err != nil {
		return err
	}
	s, err := hex.DecodeString(o.Sig)
	if err != nil || !ed25519.Verify(k, o.payload(), s) {
		return errors.New("coown: the step's signature is wrong")
	}
	if o.Cert.Owner == "" {
		return errors.New("coown: the step is nobody's")
	}
	return nil
}

// Entry is a step in the machine's list, signed by the machine.
type Entry struct {
	Seq  int    `json:"seq"`
	Prev string `json:"prev"` // the entry before
	At   int64  `json:"at"`   // unix ms, when the machine took it
	Op   Op     `json:"op"`
	Sig  string `json:"sig"`
}

func (e Entry) payload() []byte {
	e.Sig = ""
	b, _ := json.Marshal(e)
	return append([]byte("ratlines-coown-entry\x00"), b...)
}

// Hash is what the next entry's Prev is.
func (e Entry) Hash() string {
	b, _ := json.Marshal(e)
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

// Append makes the machine's next entry.
func Append(list []Entry, op Op, at time.Time, signer *cert.SigningIdentity) Entry {
	e := Entry{Seq: len(list), At: at.UnixMilli(), Op: op}
	if len(list) > 0 {
		last := list[len(list)-1]
		e.Prev, e.At = last.Hash(), max(e.At, last.At)
	}
	e.Sig = hex.EncodeToString(ed25519.Sign(signer.Private, e.payload()))
	return e
}

// Replay is what a machine's list adds up to; every signature and the
// chain are checked.
func Replay(machine, machineKey string, list []Entry) (*State, error) {
	k, err := cert.ParsePublicKey(machineKey)
	if err != nil {
		return nil, err
	}
	s := NewState(machine)
	prev, at := "", int64(0)
	for i, e := range list {
		sig, err := hex.DecodeString(e.Sig)
		if err != nil || !ed25519.Verify(k, e.payload(), sig) {
			return nil, fmt.Errorf("coown: entry %d isn't the machine's", i)
		}
		if e.Seq != i || e.Prev != prev || e.At < at {
			return nil, fmt.Errorf("coown: entry %d is out of place", i)
		}
		if err := s.Apply(e.Op, time.UnixMilli(e.At)); err != nil {
			return nil, fmt.Errorf("coown: entry %d: %w", i, err)
		}
		prev, at = e.Hash(), e.At
	}
	return s, nil
}

// --- bodies

// Founder is a person in the charter. Paid in cents.
type Founder struct {
	Owner string `json:"owner"`
	Name  string `json:"name"`
	Paid  int64  `json:"paid"`
}

// Part is a part of the machine by what counts for its price, not by its
// maker: "RAM", "DDR4, 2 × 8 GB, 3200"; with its condition.
type Part struct {
	Kind      string `json:"kind"`
	Spec      string `json:"spec"`
	Condition string `json:"condition,omitempty"`
	// Owners: owned by these people, not shared like the machine (parts.go).
	Owners []PartOwner `json:"owners,omitempty"`
	// Taken: when its owner took it out of the machine.
	Taken int64 `json:"taken,omitempty"`
}

// Charter founds the group.
type Charter struct {
	Title    string    `json:"title"`
	Founders []Founder `json:"founders"`
	Neutral  string    `json:"neutral"` // owner ID; not a co-owner ("": the network has only the two of them)
	Parts    []Part    `json:"parts"`
	Currency string    `json:"currency"`
}

// Action is a change on the machine: a request to its own agent.
type Action struct {
	Method string          `json:"method"`
	Path   string          `json:"path"`
	Body   json.RawMessage `json:"body,omitempty"`
	// First: on the machine's first network's agent (updates, networks),
	// not the one the co-owners are in.
	First bool `json:"first,omitempty"`
}

// Proposal is what's proposed; which fields count depends on What.
type Proposal struct {
	What  string  `json:"what"`
	Note  string  `json:"note,omitempty"`
	Do    *Action `json:"do,omitempty"`
	Owner string  `json:"owner,omitempty"` // remove, add, upgrade, neutral
	Name  string  `json:"name,omitempty"`  // add
	Cents int64   `json:"cents,omitempty"` // add, upgrade: what they pay in
	Value int64   `json:"value,omitempty"` // add, upgrade: what it's worth before that
	Parts []Part  `json:"parts,omitempty"`
	Deal  string  `json:"deal,omitempty"` // buy-part, take-part
	// Hours: seal: how long it may be silent; service: how long it takes.
	Hours int `json:"hours,omitempty"`
	// Accounts, with seal: whose the accounts on the machine are.
	Accounts map[string]string `json:"accounts,omitempty"`
}

// Ballot is a vote; it may be changed until the proposal is decided.
type Ballot struct {
	Proposal string `json:"proposal"`
	Yes      bool   `json:"yes"`
}

// PriceEntry is what a co-owner found a part costs, like this, used.
type PriceEntry struct {
	Payout string `json:"payout"`
	Part   int    `json:"part"`
	Cents  int64  `json:"cents"`
	Link   string `json:"link,omitempty"`
}

// PayEntry is about one payer's part of a payout.
type PayEntry struct {
	Payout string `json:"payout"`
	From   string `json:"from,omitempty"` // confirm, object
}

// Ruling settles one point: the value, or whether From paid.
type Ruling struct {
	Payout string `json:"payout"`
	Value  *int64 `json:"value,omitempty"`
	From   string `json:"from,omitempty"`
	Paid   bool   `json:"paid,omitempty"`
}

// --- state

// Member is a co-owner. Basis is what they have paid in, in cents: their
// share is that of everyone's.
type Member struct {
	Owner string `json:"owner"`
	Name  string `json:"name"`
	Basis int64  `json:"basis"`
}

// Open is a proposal and its votes.
type Open struct {
	ID       string          `json:"id"`
	By       string          `json:"by"`
	At       int64           `json:"at"`
	Proposal Proposal        `json:"proposal"`
	Votes    map[string]bool `json:"votes"`
	State    string          `json:"state"` // open, passed, rejected, expired
	Decided  int64           `json:"decided,omitempty"`
}

// Payment is one payer's part of a payout. The share it pays for is theirs
// once it came.
type Payment struct {
	Owner    string `json:"owner"`
	Cents    int64  `json:"cents"`
	Paid     int64  `json:"paid,omitempty"` // entered at
	Objected bool   `json:"objected,omitempty"`
	Done     bool   `json:"done,omitempty"`
}

// Payout pays someone who left for their share.
type Payout struct {
	ID      string                        `json:"id"`
	Owner   string                        `json:"owner"`
	Name    string                        `json:"name"`
	Why     string                        `json:"why"` // withdrew, removed
	Opened  int64                         `json:"opened"`
	Basis   int64                         `json:"basis"`
	Total   int64                         `json:"total"` // everyone's basis then
	Parts   []Part                        `json:"parts"`
	Prices  map[int]map[string]PriceEntry `json:"prices"`
	Value   int64                         `json:"value"`
	Fixed   int64                         `json:"fixed,omitempty"`
	Amount  int64                         `json:"amount,omitempty"`
	From    []*Payment                    `json:"from,omitempty"`
	Settled int64                         `json:"settled,omitempty"`
	Waited  int64                         `json:"waited,omitempty"` // since when nothing of theirs is open
	// Part: a part's payout (parts.go): a portion of it, or it bought.
	Part *int `json:"part,omitempty"`
	// Payers: who pays, by these weights (a part's other owners); else
	// the co-owners by their shares.
	Payers []PartOwner `json:"payers,omitempty"`
}

// State is what the steps so far add up to.
type State struct {
	Machine string            `json:"machine"`
	Charter *Charter          `json:"charter,omitempty"`
	ID      string            `json:"id,omitempty"` // the founding step's
	Signed  map[string]bool   `json:"signed,omitempty"`
	Active  bool              `json:"active"`
	Ended   string            `json:"ended,omitempty"` // sold, dissolved, given
	GivenTo string            `json:"given_to,omitempty"`
	Members []Member          `json:"members"`
	Invited map[string]Member `json:"invited,omitempty"` // added, not agreed yet
	// Former left and aren't paid out: they hold their share, and their
	// veto on selling, wiping and dissolving.
	Former    []Member  `json:"former,omitempty"`
	Proposals []*Open   `json:"proposals"`
	Payouts   []*Payout `json:"payouts"`
	Cut       string    `json:"cut,omitempty"` // who cut it off
	Parts     []Part    `json:"parts"`
	NeutralID string    `json:"neutral,omitempty"`
	Seal      *Seal     `json:"seal,omitempty"`
	Deals     []*Deal   `json:"deals,omitempty"`
	seen      map[string]bool
}

// NewState is a machine nobody co-owns yet.
func NewState(machine string) *State {
	return &State{Machine: machine, Signed: map[string]bool{}, Invited: map[string]Member{}, seen: map[string]bool{}}
}

func member(l []Member, owner string) int {
	return slices.IndexFunc(l, func(m Member) bool { return m.Owner == owner })
}

// Is reports whether owner is a co-owner now.
func (s *State) Is(owner string) bool { return s.Active && member(s.Members, owner) >= 0 }

// Total is what everyone paid in, those who left and aren't paid out too.
func (s *State) Total() int64 {
	var t int64
	for _, m := range append(slices.Clone(s.Members), s.Former...) {
		t += m.Basis
	}
	return t
}

// Need is who has to agree to p: "majority", "everyone", or "veto"
// (everyone, and those who left and aren't paid out).
func Need(p Proposal) string {
	switch p.What {
	case Do, Uncut, Remove, Service, BuyPart, TakePart:
		return "majority"
	case Sell, Wipe, Dissolve, Neutral, Give:
		// Who settles disputes matters to whoever isn't paid out yet.
		return "veto"
	}
	return "everyone"
}

func (s *State) voters(p Proposal) []string {
	var out []string
	for _, m := range s.Members {
		out = append(out, m.Owner)
	}
	if Need(p) == "veto" {
		for _, m := range s.Former {
			out = append(out, m.Owner)
		}
	}
	return out
}

// Apply takes a step at a time (the machine's), or says why it doesn't
// count. A refused step changes nothing but what time itself changed.
func (s *State) Apply(op Op, at time.Time) error {
	if op.Machine != s.Machine {
		return errors.New("that step is for another machine")
	}
	if err := op.Verify(); err != nil {
		return err
	}
	if s.seen[op.ID()] {
		return errors.New("that step was taken already")
	}
	s.Advance(at)
	if s.Ended != "" {
		return errors.New("this co-ownership has ended")
	}
	now, by := at.UnixMilli(), op.By()
	if err := s.apply(op, by, now); err != nil {
		return err
	}
	s.seen[op.ID()] = true
	s.resolve(now)
	return nil
}

func (s *State) apply(op Op, by string, now int64) error {
	dec := func(v any) error {
		if err := json.Unmarshal(op.Body, v); err != nil {
			return errors.New("that step can't be read")
		}
		return nil
	}
	if op.Kind == Found {
		var c Charter
		if err := dec(&c); err != nil {
			return err
		}
		if s.Active {
			return errors.New("this machine is co-owned already")
		}
		if err := c.check(by); err != nil {
			return err
		}
		s.Charter, s.ID, s.Signed = &c, op.ID(), map[string]bool{by: true}
		return nil
	}
	if s.Charter == nil {
		return errors.New("this machine isn't co-owned")
	}
	if op.Kind == Sign {
		if !s.Active {
			if slices.IndexFunc(s.Charter.Founders, func(f Founder) bool { return f.Owner == by }) < 0 {
				return errors.New("you're not one of the founders")
			}
			var ref struct{ ID string }
			if err := dec(&ref); err != nil {
				return err
			}
			if ref.ID != s.ID {
				return errors.New("the founding terms changed: look at them again")
			}
			s.Signed[by] = true
			if len(s.Signed) == len(s.Charter.Founders) {
				s.Active, s.Parts, s.NeutralID = true, s.Charter.Parts, s.Charter.Neutral
				for _, f := range s.Charter.Founders {
					s.Members = append(s.Members, Member{f.Owner, f.Name, f.Paid})
				}
			}
			return nil
		}
		m, ok := s.Invited[by]
		if !ok {
			return errors.New("you weren't asked to join")
		}
		delete(s.Invited, by)
		s.join(m)
		return nil
	}
	if !s.Active {
		return errors.New("not everyone has signed the founding terms yet")
	}
	mine := member(s.Members, by) >= 0
	switch op.Kind {
	case Sealed, Broken, Changed:
		if op.Cert.PublicKey != s.Machine {
			return errors.New("only the machine itself says that")
		}
		return s.sealStep(op, now)
	case Propose:
		if !mine {
			return errors.New("only co-owners propose")
		}
		var p Proposal
		if err := dec(&p); err != nil {
			return err
		}
		if err := s.checkProposal(p); err != nil {
			return err
		}
		s.Proposals = append(s.Proposals, &Open{ID: op.ID(), By: by, At: now, Proposal: p, Votes: map[string]bool{by: true}, State: "open"})
	case Vote:
		var b Ballot
		if err := dec(&b); err != nil {
			return err
		}
		o := s.proposal(b.Proposal)
		if o == nil || o.State != "open" {
			return errors.New("that proposal isn't open")
		}
		if !slices.Contains(s.voters(o.Proposal), by) {
			return errors.New("you don't vote on that")
		}
		o.Votes[by] = b.Yes
	case Withdraw:
		if !mine {
			return errors.New("only co-owners withdraw")
		}
		s.leave(by, "withdrew", op.ID(), now)
	case Accept, Decline:
		var e DealEntry
		if err := dec(&e); err != nil {
			return err
		}
		return s.dealStep(op.Kind, by, e, now)
	case CutOff:
		if !mine {
			return errors.New("only co-owners cut it off")
		}
		s.Cut = by
	case Price:
		var e PriceEntry
		if err := dec(&e); err != nil {
			return err
		}
		p := s.payout(e.Payout)
		switch {
		case p == nil || p.Fixed != 0:
			return errors.New("that payout's value is settled")
		case !mine && p.Owner != by:
			return errors.New("only the co-owners and who is paid out enter prices")
		case e.Part < 0 || e.Part >= len(p.Parts) || e.Cents < 0:
			return errors.New("that isn't a price for one of the parts")
		}
		if p.Prices[e.Part] == nil {
			p.Prices[e.Part] = map[string]PriceEntry{}
		}
		p.Prices[e.Part][by] = e
		s.fix(p, now)
	case Pay:
		var e PayEntry
		if err := dec(&e); err != nil {
			return err
		}
		p := s.payout(e.Payout)
		if p == nil || len(p.open(by)) == 0 {
			return errors.New("there's nothing for you to pay there")
		}
		for _, f := range p.open(by) {
			f.Paid, f.Objected = now, false
		}
	case Confirm, Object:
		var e PayEntry
		if err := dec(&e); err != nil {
			return err
		}
		p := s.payout(e.Payout)
		if p == nil || p.Owner != by || len(p.open(e.From)) == 0 {
			return errors.New("that isn't a payment to you")
		}
		for _, f := range p.open(e.From) {
			switch {
			case op.Kind == Confirm:
				s.came(p, f, now)
			case f.Paid == 0:
				return errors.New("it wasn't entered as paid")
			default:
				f.Objected = true
			}
		}
	case Rule:
		if by != s.NeutralID {
			return errors.New("only the neutral person settles that")
		}
		var r Ruling
		if err := dec(&r); err != nil {
			return err
		}
		p := s.payout(r.Payout)
		if p == nil || p.Settled != 0 {
			return errors.New("that payout isn't open")
		}
		if r.Value != nil {
			if p.Fixed != 0 || *r.Value < 0 {
				return errors.New("the value is settled")
			}
			if s.unsettled(p.Owner) {
				return errors.New("a payment of theirs isn't settled yet")
			}
			s.fixAt(p, *r.Value, now)
			return nil
		}
		found := false
		for _, f := range p.open(r.From) {
			if !f.Objected {
				continue
			}
			found, f.Objected = true, false
			if r.Paid {
				s.came(p, f, now)
			} else {
				f.Paid = 0
			}
		}
		if !found {
			return errors.New("that payment isn't disputed")
		}
	default:
		return errors.New("unknown step")
	}
	return nil
}

func (c Charter) check(by string) error {
	if c.Title == "" || len(c.Founders) < 2 {
		return errors.New("co-owning takes a title and at least two people")
	}
	var total int64
	seen := map[string]bool{}
	for _, f := range c.Founders {
		if f.Owner == "" || seen[f.Owner] || f.Paid < 0 {
			return errors.New("each founder once, with what they paid")
		}
		seen[f.Owner] = true
		total += f.Paid
	}
	switch {
	case total <= 0:
		return errors.New("someone must have paid something")
	case !seen[by]:
		return errors.New("a founder founds it")
	case c.Neutral == "" && len(c.Founders) > 2:
		return errors.New("someone who isn't one of the owners settles disputes")
	case seen[c.Neutral]:
		return errors.New("the neutral person isn't one of the owners")
	case len(c.Parts) == 0:
		return errors.New("what is it made of? (parts)")
	}
	return checkParts(c.Parts, seen)
}

func (s *State) checkProposal(p Proposal) error {
	switch p.What {
	case Do:
		if p.Do == nil || p.Do.Method == "" || p.Do.Path == "" {
			return errors.New("do what?")
		}
	case Uncut:
		if s.Cut == "" {
			return errors.New("it isn't cut off")
		}
	case Remove:
		if member(s.Members, p.Owner) < 0 {
			return errors.New("that's not a co-owner")
		}
	case Add:
		if p.Owner == "" || member(s.Members, p.Owner) >= 0 || member(s.Former, p.Owner) >= 0 || p.Owner == s.NeutralID {
			return errors.New("that person can't be added")
		}
		if p.Cents < 0 || p.Value <= 0 {
			return errors.New("what do they pay, and what is it worth before?")
		}
	case Upgrade:
		if member(s.Members, p.Owner) < 0 || p.Cents <= 0 || p.Value <= 0 {
			return errors.New("who pays what, and what is it worth before?")
		}
	case SetParts:
		if len(p.Parts) == 0 {
			return errors.New("what is it made of?")
		}
		owners := map[string]bool{}
		for _, m := range s.Members {
			owners[m.Owner] = true
		}
		if err := checkParts(p.Parts, owners); err != nil {
			return err
		}
		if len(s.Deals) > 0 && slices.ContainsFunc(s.Deals, func(d *Deal) bool { return d.State == "open" || d.State == "offered" }) {
			return errors.New("a part is being decided: the list waits")
		}
	case BuyPart, TakePart:
		return s.checkDeal(p)
	case Neutral:
		if p.Owner == "" || member(s.Members, p.Owner) >= 0 || member(s.Former, p.Owner) >= 0 {
			return errors.New("the neutral person isn't one of the owners")
		}
	case SealIt:
		if p.Hours < 1 {
			return errors.New("how many hours may it be silent?")
		}
		for _, o := range p.Accounts {
			if member(s.Members, o) < 0 {
				return errors.New("an account belongs to one of the owners")
			}
		}
	case Service:
		if p.Hours < 1 || p.Hours > 72 {
			return errors.New("planned work takes 1 to 72 hours")
		}
	case Give:
		if member(s.Members, p.Owner) < 0 {
			return errors.New("it goes to one of its owners")
		}
	case Sell, Wipe, Dissolve:
	default:
		return errors.New("unknown proposal")
	}
	return nil
}

func (s *State) proposal(id string) *Open {
	for _, o := range s.Proposals {
		if o.ID == id {
			return o
		}
	}
	return nil
}

func (s *State) payout(id string) *Payout {
	for _, p := range s.Payouts {
		if p.ID == id {
			return p
		}
	}
	return nil
}

// resolve decides what can be decided, oldest first; a decision may change
// who votes on the others.
func (s *State) resolve(now int64) {
	for again := true; again; {
		again = false
		for _, o := range s.Proposals {
			if o.State != "open" || s.Ended != "" {
				continue
			}
			if v := s.verdict(o); v != "open" {
				o.State, o.Decided = v, now
				if v == "passed" {
					s.carryOut(o, now)
				}
				again = true
				break
			}
		}
	}
}

func (s *State) verdict(o *Open) string {
	voters := s.voters(o.Proposal)
	yes, no := 0, 0
	for _, v := range voters {
		switch y, voted := o.Votes[v]; {
		case voted && y:
			yes++
		case voted:
			no++
		}
	}
	if Need(o.Proposal) == "majority" {
		switch {
		case yes*2 > len(voters):
			return "passed"
		case no*2 >= len(voters): // no majority possible anymore
			return "rejected"
		}
		return "open"
	}
	switch {
	case no > 0:
		return "rejected"
	case len(voters) > 0 && yes == len(voters):
		return "passed"
	}
	return "open"
}

// carryOut is what a passed proposal changes here (Do is the machine's).
func (s *State) carryOut(o *Open, now int64) {
	p := o.Proposal
	if o.Proposal.What != Do && s.checkProposal(p) != nil {
		o.State = "rejected" // overtaken by another decision
		return
	}
	switch p.What {
	case Uncut:
		s.Cut = ""
	case Remove:
		s.leave(p.Owner, "removed", o.ID, now)
	case Add:
		s.revalue(p.Value)
		s.Invited[p.Owner] = Member{p.Owner, p.Name, p.Cents}
	case Upgrade:
		s.revalue(p.Value)
		s.Members[member(s.Members, p.Owner)].Basis += p.Cents
	case SetParts:
		s.Parts = p.Parts
	case BuyPart, TakePart:
		s.carryDeal(p, now)
	case Neutral:
		s.NeutralID = p.Owner
	case Sell:
		s.Ended = "sold"
	case Dissolve:
		s.Ended = "dissolved"
	case Give:
		s.Ended, s.GivenTo = "given", p.Owner
	}
}

func (s *State) join(m Member) { s.Members = append(s.Members, m) }

// revalue makes everyone's basis add up to value, in the same proportion.
func (s *State) revalue(value int64) {
	all := make([]*int64, 0, len(s.Members)+len(s.Former))
	var w []int64
	for i := range s.Members {
		all, w = append(all, &s.Members[i].Basis), append(w, s.Members[i].Basis)
	}
	for i := range s.Former {
		all, w = append(all, &s.Former[i].Basis), append(w, s.Former[i].Basis)
	}
	for i, v := range split(value, w) {
		*all[i] = v
	}
}

// leave takes owner out: no more votes or use; a payout for their share.
func (s *State) leave(owner, why, id string, now int64) {
	i := member(s.Members, owner)
	m := s.Members[i]
	total := s.Total()
	s.Members = slices.Delete(s.Members, i, i+1)
	s.Former = append(s.Former, m)
	// What they haven't paid of others' payouts falls to the rest.
	for _, p := range s.Payouts {
		if len(s.Members) == 0 {
			break
		}
		if p.Payers != nil {
			p.Payers = slices.DeleteFunc(p.Payers, func(o PartOwner) bool { return o.Owner == owner })
			if len(p.Payers) == 0 {
				continue // nobody else owns that part: it stays theirs to pay
			}
		}
		for k := 0; k < len(p.From); k++ {
			if f := p.From[k]; f.Owner == owner && !f.Done && f.Paid == 0 {
				p.From = slices.Delete(p.From, k, k+1)
				k--
				s.owe(p, f.Cents, now)
			}
		}
	}
	p := &Payout{ID: id, Owner: owner, Name: m.Name, Why: why, Opened: now, Basis: m.Basis, Total: total,
		Parts: s.SharedParts(), Prices: map[int]map[string]PriceEntry{}}
	s.Payouts = append(s.Payouts, p)
	if m.Basis == 0 && !s.unsettled(owner) { // nothing to pay
		s.fixAt(p, 0, now)
	}
	s.partsOf(owner, m.Name, id, now)
}

// eligible enter prices for p.
func (s *State) eligible(p *Payout) int { return len(s.Members) + 1 }

// fixable: p's value can be settled at now. Everyone entered prices, or
// time is up and at least two did; and no payment its owner entered for
// someone else waits (their own share depends on it).
func (s *State) fixable(p *Payout, now int64) bool {
	if p.Fixed != 0 || s.unsettled(p.Owner) {
		return false
	}
	want := s.eligible(p)
	if now-p.Opened >= days(PriceDays) {
		want = min(2, want)
	}
	for i := range p.Parts {
		if len(p.Prices[i]) < want {
			return false
		}
	}
	return true
}

// fix settles p's value, if it can be: each part's median.
func (s *State) fix(p *Payout, now int64) {
	if !s.fixable(p, now) {
		return
	}
	var value int64
	for i := range p.Parts {
		var l []int64
		for _, e := range p.Prices[i] {
			l = append(l, e.Cents)
		}
		value += median(l)
	}
	s.fixAt(p, value, now)
}

func (s *State) fixAt(p *Payout, value, now int64) {
	p.Value, p.Fixed = value, now
	if p.Total > 0 {
		p.Amount = mulDiv(value, p.Basis, p.Total)
	}
	s.owe(p, p.Amount, now)
}

// owe has the co-owners pay cents of p, in proportion to their shares.
func (s *State) owe(p *Payout, cents, now int64) {
	var w []int64
	var who []string
	if p.Payers != nil {
		for _, o := range p.Payers {
			w, who = append(w, o.Paid), append(who, o.Owner)
		}
	} else {
		for _, m := range s.Members {
			w, who = append(w, m.Basis), append(who, m.Owner)
		}
	}
	var none []*Payment
	for i, c := range split(cents, w) {
		owner := who[i]
		k := slices.IndexFunc(p.From, func(f *Payment) bool { return f.Owner == owner && !f.Done && f.Paid == 0 })
		if k >= 0 {
			p.From[k].Cents += c
			continue
		}
		f := &Payment{Owner: owner, Cents: c}
		p.From = append(p.From, f)
		if c == 0 {
			none = append(none, f)
		}
	}
	for _, f := range none {
		s.came(p, f, now)
	}
}

// open are owner's payments of p that aren't done.
func (p *Payout) open(owner string) []*Payment {
	var out []*Payment
	for _, f := range p.From {
		if f.Owner == owner && !f.Done {
			out = append(out, f)
		}
	}
	return out
}

// unsettled: owner entered a payment that isn't confirmed yet (their own
// share depends on it).
func (s *State) unsettled(owner string) bool {
	for _, p := range s.Payouts {
		for _, f := range p.From {
			if f.Owner == owner && !f.Done && f.Paid != 0 {
				return true
			}
		}
	}
	return false
}

// came is a payment that arrived: its payer takes over the part of the
// share it pays for. After the last one, who left has no more say.
func (s *State) came(p *Payout, f *Payment, now int64) {
	var cents, left int64
	for _, o := range p.From {
		if !o.Done {
			cents, left = cents+o.Cents, left+1
		}
	}
	f.Done, f.Objected = true, false
	if p.Part != nil {
		s.cameForPart(p, f, left == 1)
		if left == 1 {
			p.Settled = now
		}
		return
	}
	i := member(s.Former, p.Owner)
	if i < 0 {
		return
	}
	move := s.Former[i].Basis
	switch {
	case left == 1:
	case cents > 0:
		move = mulDiv(move, f.Cents, cents)
	default:
		move /= left
	}
	s.Former[i].Basis -= move
	for _, l := range [][]Member{s.Members, s.Former} {
		if j := member(l, f.Owner); j >= 0 {
			l[j].Basis += move
			if k := slices.IndexFunc(s.Payouts, func(q *Payout) bool { return q.Owner == f.Owner && q.Fixed == 0 }); k >= 0 {
				// They left meanwhile: it's paid out to them too.
				s.Payouts[k].Basis += move
				s.Payouts[k].Waited = now
			}
			break
		}
	}
	if left == 1 {
		p.Settled = now
		s.Former = slices.Delete(s.Former, i, i+1)
	}
}

// Advance is what time alone changes until at: each thing at the moment
// it's due, so it doesn't matter when anyone looks.
func (s *State) Advance(at time.Time) {
	now := at.UnixMilli()
	for s.Ended == "" {
		due := int64(0)
		var act func()
		next := func(t int64, f func()) {
			if t <= now && (act == nil || t < due) {
				due, act = t, f
			}
		}
		for _, o := range s.Proposals {
			if o.State == "open" {
				next(o.At+days(VoteDays), func() { o.State, o.Decided = "expired", due })
			}
		}
		for _, p := range s.Payouts {
			if p.Settled != 0 {
				continue
			}
			if s.fixable(p, p.Opened+days(PriceDays)) {
				next(max(p.Opened+days(PriceDays), p.Waited), func() { s.fix(p, due) })
			}
			for _, f := range p.From {
				if !f.Done && f.Paid != 0 && !f.Objected {
					next(f.Paid+days(ConfirmDays), func() { s.came(p, f, due) })
				}
			}
		}
		s.dueDeals(next, &due)
		if act == nil {
			return
		}
		act()
		s.resolve(due)
	}
}

// Overdue are the payouts not paid in time: the machine is to be sold and
// the money split by shares, as everyone agreed when founding.
func (s *State) Overdue(at time.Time) []string {
	var out []string
	for _, p := range s.Payouts {
		if p.Settled == 0 && p.Fixed != 0 && at.UnixMilli()-p.Fixed >= days(PayDays) {
			out = append(out, p.ID)
		}
	}
	return out
}

func days(n int) int64 { return int64(n) * 24 * int64(time.Hour/time.Millisecond) }

func median(l []int64) int64 {
	slices.Sort(l)
	n := len(l)
	if n%2 == 1 {
		return l[n/2]
	}
	return (l[n/2-1] + l[n/2]) / 2
}
