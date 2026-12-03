package coown

import (
	"encoding/json"
	"fmt"
	"testing"
	"time"

	"github.com/I232826/Ratlines/pkg/cert"
)

type world struct {
	t      *testing.T
	s      *State
	now    time.Time
	n      int
	people map[string]person
	list   []Entry
	box    *cert.SigningIdentity
}

type person struct {
	c cert.Certificate
	k *cert.SigningIdentity
}

func newWorld(t *testing.T) *world {
	w := &world{t: t, s: NewState("box"), now: time.UnixMilli(1_800_000_000_000), people: map[string]person{}}
	w.box, _ = cert.NewSigningIdentity()
	w.people["box"] = person{cert.Certificate{Name: "box", Owner: "user:box", PublicKey: "box", SigningKey: w.box.PublicKeyHex()}, w.box}
	for _, n := range []string{"a", "b", "c", "d", "e", "n", "x"} {
		k, _ := cert.NewSigningIdentity()
		w.people[n] = person{cert.Certificate{Name: n, Owner: "user:" + n, SigningKey: k.PublicKeyHex()}, k}
	}
	return w
}

func (w *world) try(who, kind string, body any) (string, error) {
	w.n++
	w.now = w.now.Add(time.Second)
	op, err := NewOp("box", kind, body, w.now, w.people[who].c, w.people[who].k)
	if err != nil {
		w.t.Fatal(err)
	}
	if err := w.s.Apply(op, w.now); err != nil {
		return "", err
	}
	w.list = append(w.list, Append(w.list, op, w.now, w.box))
	return op.ID(), nil
}

func (w *world) do(who, kind string, body any) string {
	w.t.Helper()
	id, err := w.try(who, kind, body)
	if err != nil {
		w.t.Fatalf("%s %s: %v", who, kind, err)
	}
	return id
}

func (w *world) no(who, kind string, body any) {
	w.t.Helper()
	if _, err := w.try(who, kind, body); err == nil {
		w.t.Fatalf("%s %s: it counted, but shouldn't", who, kind)
	}
}

func (w *world) later(d int) {
	w.now = w.now.Add(time.Duration(d) * 24 * time.Hour)
	w.s.Advance(w.now)
}

func (w *world) found(paid map[string]int64, order ...string) {
	w.t.Helper()
	c := Charter{Title: "gaming box", Neutral: "user:n", Currency: "EUR", Parts: []Part{{Kind: "GPU", Spec: "RX 7600, 8 GB"}, {Kind: "RAM", Spec: "DDR4, 2 × 8 GB, 3200"}}}
	for _, o := range order {
		c.Founders = append(c.Founders, Founder{"user:" + o, o, paid[o]})
	}
	id := w.do(order[0], Found, c)
	for _, o := range order[1:] {
		w.do(o, Sign, map[string]string{"ID": id})
	}
	if !w.s.Active {
		w.t.Fatal("everyone signed, but it isn't active")
	}
}

func (w *world) state(id string) string { return w.s.proposal(id).State }

func (w *world) basis(who string) int64 {
	for _, m := range append(append([]Member{}, w.s.Members...), w.s.Former...) {
		if m.Owner == "user:"+who {
			return m.Basis
		}
	}
	return -1
}

func (w *world) want(want map[string]int64) {
	w.t.Helper()
	for who, v := range want {
		if got := w.basis(who); got != v {
			w.t.Errorf("%s: %d, not %d", who, got, v)
		}
	}
}

func (w *world) replays() {
	w.t.Helper()
	s, err := Replay("box", w.box.PublicKeyHex(), w.list)
	if err != nil {
		w.t.Fatal(err)
	}
	s.Advance(w.now)
	a, _ := json.Marshal(s)
	b, _ := json.Marshal(w.s)
	if string(a) != string(b) {
		w.t.Errorf("the list adds up to something else:\n%s\n%s", a, b)
	}
}

func TestFounding(t *testing.T) {
	w := newWorld(t)
	c := Charter{Title: "box", Neutral: "user:n", Parts: []Part{{Spec: "x"}}, Founders: []Founder{{"user:a", "a", 100}, {"user:b", "b", 0}}}
	w.no("x", Found, c) // not one of them
	bad := c
	bad.Neutral = "user:b"
	w.no("a", Found, bad)
	id := w.do("a", Found, c)
	w.no("a", Propose, Proposal{What: Sell}) // not signed by all yet
	w.no("x", Sign, map[string]string{"ID": id})
	c.Title = "other terms"
	id2 := w.do("b", Found, c) // new terms: signatures start over
	w.no("a", Sign, map[string]string{"ID": id})
	w.do("a", Sign, map[string]string{"ID": id2})
	w.no("a", Found, c)
	w.replays()
}

func TestMajorities(t *testing.T) {
	act := Proposal{What: Do, Do: &Action{Method: "PUT", Path: "/offers/play"}}
	for n, need := range map[int]int{2: 2, 3: 2, 4: 3, 5: 3} {
		w := newWorld(t)
		all := []string{"a", "b", "c", "d", "e"}[:n]
		w.found(map[string]int64{"a": 1000}, all...) // shares don't matter
		for _, p := range []Proposal{act, {What: Remove, Owner: "user:" + all[n-1]}} {
			id := w.do("a", Propose, p)
			for k := 1; k < need; k++ {
				if w.state(id) != "open" {
					t.Fatalf("%d co-owners, %s: %s after %d", n, p.What, w.state(id), k)
				}
				w.do(all[k], Vote, Ballot{id, true})
			}
			if w.state(id) != "passed" {
				t.Fatalf("%d co-owners, %s: %s after %d", n, p.What, w.state(id), need)
			}
		}
		w.replays()
	}
}

func TestNoMajorityAndChanges(t *testing.T) {
	w := newWorld(t)
	w.found(map[string]int64{"a": 1, "b": 1, "c": 1, "d": 1}, "a", "b", "c", "d")
	id := w.do("a", Propose, Proposal{What: Remove, Owner: "user:d"})
	w.do("b", Vote, Ballot{id, true})
	w.do("b", Vote, Ballot{id, false}) // changed
	w.do("d", Vote, Ballot{id, false}) // a tie: they stay
	if w.state(id) != "rejected" || !w.s.Is("user:d") {
		t.Fatal(w.state(id))
	}
	w.no("b", Vote, Ballot{id, true})
	w.no("x", Propose, Proposal{What: Sell})
	w.no("n", Vote, Ballot{id, true})
	old := w.do("a", Propose, Proposal{What: Do, Do: &Action{Method: "POST", Path: "/update"}})
	for _, who := range []string{"n", "x"} { // an open proposal
		if _, err := w.try(who, Vote, Ballot{old, true}); err == nil || err.Error() != "you don't vote on that" {
			t.Fatal(who, err)
		}
	}
	w.later(VoteDays)
	if w.state(old) != "expired" {
		t.Fatal(w.state(old))
	}
	w.replays()
}

func TestAStepCountsOnce(t *testing.T) {
	w := newWorld(t)
	w.found(map[string]int64{"a": 1, "b": 1}, "a", "b")
	p := w.people["a"]
	op, _ := NewOp("box", CutOff, nil, w.now, p.c, p.k)
	if err := w.s.Apply(op, w.now); err != nil {
		t.Fatal(err)
	}
	if w.s.Apply(op, w.now) == nil {
		t.Fatal("twice")
	}
	op.At++
	if w.s.Apply(op, w.now) == nil {
		t.Fatal("changed after signing")
	}
	op2, _ := NewOp("elsewhere", Withdraw, nil, w.now, p.c, p.k)
	if w.s.Apply(op2, w.now) == nil {
		t.Fatal("another machine's step")
	}
	id := w.do("b", Propose, Proposal{What: Uncut})
	w.do("a", Vote, Ballot{id, true})
	if w.s.Cut != "" {
		t.Fatal("still cut off")
	}
}

func TestUpgradeAndPayout(t *testing.T) {
	w := newWorld(t)
	w.found(map[string]int64{"a": 50000, "b": 30000, "c": 20000}, "a", "b", "c")
	// A card for 200 €, at 800 €: 60 / 24 / 16 %.
	up := w.do("a", Propose, Proposal{What: Upgrade, Owner: "user:a", Cents: 20000, Value: 80000})
	w.do("b", Vote, Ballot{up, true})
	if w.state(up) != "open" {
		t.Fatal("shares changed without everyone")
	}
	w.do("c", Vote, Ballot{up, true})
	w.want(map[string]int64{"a": 60000, "b": 24000, "c": 16000})

	rm := w.do("a", Propose, Proposal{What: Remove, Owner: "user:c"})
	w.do("b", Vote, Ballot{rm, true})
	if w.s.Is("user:c") {
		t.Fatal("c is still in")
	}
	// No votes, but the veto until paid.
	act := w.do("a", Propose, Proposal{What: Do, Do: &Action{Method: "POST", Path: "/update"}})
	w.no("c", Vote, Ballot{act, true})
	sell := w.do("a", Propose, Proposal{What: Sell})
	w.do("b", Vote, Ballot{sell, true})
	if w.state(sell) != "open" {
		t.Fatal("sold over c's veto")
	}
	w.do("c", Vote, Ballot{sell, false})
	if w.state(sell) != "rejected" || w.s.Ended != "" {
		t.Fatal(w.state(sell))
	}
	// 900 €: the median of what they found.
	price := func(who string, part int, cents int64) { w.do(who, Price, PriceEntry{rm, part, cents, ""}) }
	price("a", 0, 60000)
	price("b", 0, 70000)
	price("c", 0, 99000)
	price("a", 1, 10000)
	price("b", 1, 20000)
	w.no("x", Price, PriceEntry{rm, 1, 1, ""})
	w.no("a", Pay, PayEntry{Payout: rm}) // no value yet
	price("c", 1, 30000)
	p := w.s.payout(rm)
	if p.Value != 90000 || p.Amount != 14400 {
		t.Fatal(p.Value, p.Amount)
	}
	if p.From[0].Cents != 10286 || p.From[1].Cents != 4114 {
		t.Fatal(p.From[0], p.From[1])
	}
	w.no("a", Confirm, PayEntry{rm, "user:a"})
	w.do("a", Pay, PayEntry{Payout: rm})
	w.do("c", Confirm, PayEntry{rm, "user:a"})
	if p.Settled != 0 || len(w.s.Former) != 1 {
		t.Fatal("settled with b's part missing")
	}
	w.do("b", Pay, PayEntry{Payout: rm})
	w.later(ConfirmDays - 1)
	if p.Settled != 0 {
		t.Fatal("too early")
	}
	w.later(1) // c said nothing
	if p.Settled == 0 || len(w.s.Former) != 0 || w.s.Total() != 100000 {
		t.Fatal(p, w.s.Former, w.s.Total())
	}
	if a := float64(w.basis("a")) / 1000; fmt.Sprintf("%.1f", a) != "71.4" {
		t.Fatal(a)
	}
	// Now c has no more say.
	sell = w.do("a", Propose, Proposal{What: Sell})
	w.do("b", Vote, Ballot{sell, true})
	if w.s.Ended != "sold" {
		t.Fatal(w.state(sell))
	}
	w.no("a", Propose, Proposal{What: Sell})
	w.replays()
}

func TestDisputes(t *testing.T) {
	w := newWorld(t)
	w.found(map[string]int64{"a": 1, "b": 1}, "a", "b")
	id := w.do("b", Withdraw, nil)
	w.no("b", Withdraw, nil)
	if w.s.Is("user:b") {
		t.Fatal("withdrawn, but in")
	}
	v := int64(50000)
	w.no("a", Rule, Ruling{Payout: id, Value: &v}) // not the neutral one
	w.do("n", Rule, Ruling{Payout: id, Value: &v})
	w.do("a", Pay, PayEntry{Payout: id})
	w.do("b", Object, PayEntry{id, "user:a"})
	w.later(ConfirmDays + 1)
	if w.s.payout(id).Settled != 0 {
		t.Fatal("settled while disputed")
	}
	w.do("n", Rule, Ruling{Payout: id, From: "user:a"}) // not paid
	w.no("n", Rule, Ruling{Payout: id, From: "user:a", Paid: true})
	w.later(PayDays)
	if o := w.s.Overdue(w.now); len(o) != 1 {
		t.Fatal(o)
	}
	w.do("a", Pay, PayEntry{Payout: id})
	w.do("b", Confirm, PayEntry{id, "user:a"})
	w.want(map[string]int64{"a": 2, "b": -1})
	w.replays()
}

func TestPricesWithoutEveryone(t *testing.T) {
	w := newWorld(t)
	w.found(map[string]int64{"a": 1, "b": 1, "c": 1}, "a", "b", "c")
	id := w.do("c", Withdraw, nil)
	for part := 0; part < 2; part++ {
		w.do("a", Price, PriceEntry{id, part, 100, ""})
	}
	w.later(PriceDays + 1)
	if w.s.payout(id).Fixed != 0 {
		t.Fatal("one person's prices settled it")
	}
	for part := 0; part < 2; part++ {
		w.do("c", Price, PriceEntry{id, part, 200, ""})
	}
	if p := w.s.payout(id); p.Value != 300 || p.Amount != 100 {
		t.Fatal(p.Value, p.Amount)
	}
	w.replays()
}

// Someone who still owes leaves: the rest owe it. Someone who paid leaves:
// what they bought is paid out to them.
func TestLeavingWhileOwing(t *testing.T) {
	w := newWorld(t)
	w.found(map[string]int64{"a": 25000, "b": 25000, "c": 25000, "d": 25000}, "a", "b", "c", "d")
	v := int64(100000)
	one := w.do("d", Withdraw, nil)
	w.do("n", Rule, Ruling{Payout: one, Value: &v}) // 250 €: three ways
	w.do("a", Pay, PayEntry{Payout: one})
	w.do("d", Confirm, PayEntry{one, "user:a"})
	w.want(map[string]int64{"a": 33334, "b": 25000})
	w.do("b", Pay, PayEntry{Payout: one}) // not confirmed yet
	two := w.do("b", Withdraw, nil)
	w.no("n", Rule, Ruling{Payout: two, Value: &v})
	w.do("d", Confirm, PayEntry{one, "user:b"})
	w.do("n", Rule, Ruling{Payout: two, Value: &v})
	if got := w.s.payout(two).Amount; got != 33333 && got != 33334 {
		t.Fatal("b isn't paid for what they bought:", got)
	}
	three := w.do("a", Withdraw, nil) // owes b: that's c's now
	for _, f := range w.s.payout(two).From {
		if !f.Done && f.Owner != "user:c" {
			t.Fatal("still owed by", f.Owner)
		}
	}
	w.do("n", Rule, Ruling{Payout: three, Value: &v})
	for _, id := range []string{one, two, three} {
		w.do("c", Pay, PayEntry{Payout: id})
		w.do(map[string]string{one: "d", two: "b", three: "a"}[id], Confirm, PayEntry{id, "user:c"})
	}
	if w.s.Total() != 100000 || w.basis("c") != 100000 || len(w.s.Former) != 0 {
		t.Fatal(w.s.Total(), w.basis("c"), w.s.Former)
	}
	w.replays()
}

func TestAddAndLastOneLeft(t *testing.T) {
	w := newWorld(t)
	w.found(map[string]int64{"a": 100, "b": 100}, "a", "b")
	w.no("a", Propose, Proposal{What: Add, Owner: "user:n", Name: "n", Value: 200})
	add := w.do("a", Propose, Proposal{What: Add, Owner: "user:c", Name: "c", Cents: 100, Value: 200})
	w.do("b", Vote, Ballot{add, true})
	if w.s.Is("user:c") {
		t.Fatal("in without agreeing")
	}
	w.do("c", Sign, map[string]string{})
	if !w.s.Is("user:c") || w.s.Total() != 300 {
		t.Fatal(w.s.Total())
	}
	for _, who := range []string{"a", "b", "c"} {
		w.do(who, Withdraw, nil)
	}
	if len(w.s.Members) != 0 || len(w.s.Former) != 3 {
		t.Fatal(w.s.Members, w.s.Former)
	}
	w.replays()
}

func TestTamperedList(t *testing.T) {
	w := newWorld(t)
	w.found(map[string]int64{"a": 1, "b": 1}, "a", "b")
	w.do("a", CutOff, nil)
	if _, err := Replay("box", w.people["x"].k.PublicKeyHex(), w.list); err == nil {
		t.Fatal("another machine's list")
	}
	if _, err := Replay("box", w.box.PublicKeyHex(), w.list[1:]); err == nil {
		t.Fatal("a step is missing")
	}
	l := append([]Entry{}, w.list...)
	l[2].At += 5
	if _, err := Replay("box", w.box.PublicKeyHex(), l); err == nil {
		t.Fatal("a changed entry")
	}
}

func TestSplit(t *testing.T) {
	for _, c := range []struct {
		total int64
		w     []int64
	}{{100, []int64{1, 1, 1}}, {14400, []int64{60000, 24000}}, {1, []int64{0, 0}}, {0, []int64{5}}, {9_000_000_000_000, []int64{9_000_000_000_000, 1}}} {
		var sum int64
		for _, v := range split(c.total, c.w) {
			if v < 0 {
				t.Fatal(c)
			}
			sum += v
		}
		if sum != c.total {
			t.Fatal(c, sum)
		}
	}
}

func TestSeal(t *testing.T) {
	w := newWorld(t)
	w.found(map[string]int64{"a": 1, "b": 1, "c": 1}, "a", "b", "c")
	m := json.RawMessage(`{"x":1}`)
	w.no("box", Sealed, SealedEntry{"", m})
	w.no("a", Propose, Proposal{What: SealIt})
	w.no("a", Propose, Proposal{What: SealIt, Hours: 24, Accounts: map[string]string{"x": "user:x"}})
	id := w.do("a", Propose, Proposal{What: SealIt, Hours: 24, Accounts: map[string]string{"bea": "user:b"}})
	w.do("b", Vote, Ballot{id, true})
	w.no("box", Sealed, SealedEntry{id, m}) // everyone decides it
	w.do("c", Vote, Ballot{id, true})
	w.no("a", Sealed, SealedEntry{id, m}) // the machine says so, nobody else
	w.do("box", Sealed, SealedEntry{id, m})
	w.no("box", Sealed, SealedEntry{id, m})
	w.no("a", Broken, BrokenEntry{What: "x"})
	w.no("box", Changed, ChangedEntry{"kernel", m}) // not planned
	sv := w.do("a", Propose, Proposal{What: Service, Hours: 2})
	w.do("b", Vote, Ballot{sv, true}) // a majority plans work
	w.do("box", Changed, ChangedEntry{"kernel", json.RawMessage(`{"x":2}`)})
	if string(w.s.Seal.Measure) != `{"x":2}` || w.s.Seal.Changed[0].Proposal != sv {
		t.Fatal(w.s.Seal)
	}
	w.now = w.now.Add(3 * time.Hour)
	w.no("box", Changed, ChangedEntry{"kernel", m})
	w.do("box", Broken, BrokenEntry{"program changed", "user:b"})
	w.no("box", Broken, BrokenEntry{"program changed", "user:b"}) // once
	w.no("box", Sealed, SealedEntry{id, m})                       // not by itself
	id = w.do("a", Propose, Proposal{What: SealIt, Hours: 24})
	w.do("b", Vote, Ballot{id, true})
	if len(w.s.Seal.Broken) != 1 {
		t.Fatal("the break is gone")
	}
	w.do("c", Vote, Ballot{id, true})
	w.do("box", Sealed, SealedEntry{id, m})
	if len(w.s.Seal.Broken) != 0 {
		t.Fatal("still broken after sealing anew")
	}
	w.replays()
}

func TestTwoPeopleWithoutANeutralOne(t *testing.T) {
	w := newWorld(t)
	c := Charter{Title: "box", Parts: []Part{{Spec: "x"}}, Founders: []Founder{{"user:a", "a", 100}, {"user:b", "b", 100}}}
	three := c
	three.Founders = append(append([]Founder{}, c.Founders...), Founder{"user:c", "c", 1})
	w.no("a", Found, three)
	id := w.do("a", Found, c)
	w.do("b", Sign, map[string]string{"ID": id})
	out := w.do("b", Withdraw, nil)
	// The one who's left doesn't appoint someone alone.
	n := w.do("a", Propose, Proposal{What: Neutral, Owner: "user:n"})
	if w.s.NeutralID != "" || w.state(n) != "open" {
		t.Fatal("a appointed who settles it")
	}
	v := int64(1)
	w.no("n", Rule, Ruling{Payout: out, Value: &v})
	w.do("b", Vote, Ballot{n, true})
	if w.s.NeutralID != "user:n" {
		t.Fatal(w.state(n))
	}
	w.do("a", Price, PriceEntry{out, 0, 200, ""})
	w.do("b", Price, PriceEntry{out, 0, 300, ""})
	if p := w.s.payout(out); p.Value != 250 || p.Amount != 125 {
		t.Fatal(p.Value, p.Amount)
	}
	w.replays()
}

func TestGive(t *testing.T) {
	w := newWorld(t)
	w.found(map[string]int64{"a": 1, "b": 1}, "a", "b")
	w.no("a", Propose, Proposal{What: Give, Owner: "user:x"})
	out := w.do("b", Withdraw, nil)
	id := w.do("a", Propose, Proposal{What: Give, Owner: "user:a"})
	if w.s.Ended != "" {
		t.Fatal("given over b's veto")
	}
	w.do("b", Vote, Ballot{id, true})
	if w.s.Ended != "given" || w.s.GivenTo != "user:a" {
		t.Fatal(w.s.Ended, w.s.GivenTo)
	}
	_ = out
	w.no("a", Propose, Proposal{What: Sell})
	w.replays()
}
