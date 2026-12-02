package revocation

import (
	"testing"
	"time"

	"github.com/I232826/Ratlines/pkg/cert"
)

type who struct {
	key *cert.SigningIdentity // owner
	oc  cert.OwnerCert
	dev *cert.SigningIdentity
	c   cert.Certificate
}

type net struct {
	t  *testing.T
	a  *cert.SigningIdentity
	ta cert.TrustAnchors
}

func (n *net) id() *cert.SigningIdentity {
	k, err := cert.NewSigningIdentity()
	if err != nil {
		n.t.Fatal(err)
	}
	return k
}

func (n *net) person(name string, via *who) *who {
	w := &who{key: n.id(), dev: n.id()}
	var err error
	if via == nil {
		w.oc, err = cert.SignOwnerCert(cert.Owner{ID: cert.UserOwnerID(w.key), Name: name}, w.key.PublicKeyHex(), []string{"member"}, time.Time{}, n.a)
	} else {
		w.oc, err = cert.InviteOwnerCert(name, w.key.PublicKeyHex(), []string{"member"}, time.Time{}, via.oc, via.key)
	}
	if err != nil {
		n.t.Fatal(err)
	}
	w.c = n.device(name, w)
	return w
}

func (n *net) device(name string, w *who) cert.Certificate {
	c, err := cert.SignDeviceCert(name, "wg-"+name, w.dev.PublicKeyHex(), []string{"member"}, time.Time{}, w.oc, w.key)
	if err != nil {
		n.t.Fatal(err)
	}
	return c
}

func newNet(t *testing.T) *net {
	cert.ResetRetired()
	t.Cleanup(cert.ResetRetired)
	n := &net{t: t}
	n.a = n.id()
	n.ta, _ = cert.NewTrustAnchors([]string{n.a.PublicKeyHex()})
	return n
}

func TestStolenMachine(t *testing.T) {
	n := newNet(t)
	ann, bea, cem, thief := n.person("ann", nil), n.person("bea", nil), n.person("cem", nil), n.person("thief", nil)
	box := n.person("box", ann)
	all := []string{ann.c.Owner, bea.c.Owner, cem.c.Owner}
	r1 := NewRoll(5, all, box.c, box.dev)
	s := &OwnerStore{Anchors: n.ta}
	if !s.AddRoll(r1) || s.AddRoll(r1) {
		t.Fatal("the roll")
	}

	// Only co-owners cut it off.
	fake := NewOwnerCut("box", "", 1, r1, thief.c, thief.dev)
	if s.AddCut(fake) {
		t.Fatal("a stranger cut it off")
	}
	forged := NewRoll(9, []string{thief.c.Owner}, thief.c, thief.dev)
	forged.Owner = box.c.Owner
	if s.AddRoll(forged) || s.AddCut(NewOwnerCut("box", "", 1, forged, thief.c, thief.dev)) {
		t.Fatal("a roll the machine didn't sign")
	}

	// The thief has the machine: another owner key that keeps nothing.
	nk := n.id()
	noc, err := cert.SucceedOwnerCert(box.oc, nk.PublicKeyHex(), cert.HandOver(box.key, box.oc.Owner, nk.PublicKeyHex()), ann.key, &ann.oc)
	if err != nil {
		t.Fatal(err)
	}
	x, err := cert.NewSuccession(box.key, nk, noc, nil)
	if err != nil {
		t.Fatal(err)
	}
	if ok, err := cert.Accept(x, n.ta); !ok || err != nil {
		t.Fatal(ok, err)
	}
	if box.c.Verify(n.ta) == nil {
		t.Fatal("the old certificate still counts")
	}
	again := &who{key: nk, oc: noc, dev: n.id()}
	again.c = n.device("other", again)
	friend := n.person("friend", again) // let in with the machine's identity

	cut := NewOwnerCut("box", "stolen", 10, r1, bea.c, bea.dev)
	if !s.AddCut(cut) {
		t.Fatal("bea's cut-off doesn't count:", cut.Verify(n.ta))
	}
	for name, c := range map[string]cert.Certificate{"it": box.c, "other keys": again.c, "who it let in": friend.c} {
		if _, ok := s.CutOff(c); !ok {
			t.Fatal(name, "isn't cut off")
		}
	}
	for _, w := range []*who{ann, bea, cem, thief} {
		if _, ok := s.CutOff(w.c); ok {
			t.Fatal(w.c.Name, "is cut off too")
		}
	}

	// The thief's own roll and lift change nothing.
	mine := NewRoll(50, []string{thief.c.Owner}, box.c, box.dev)
	mine.Sign(thief.c, thief.dev)
	s.AddRoll(mine)
	l := cut
	l.Lift(thief.c, thief.dev)
	s.AddCut(l)
	own := NewOwnerCut("box", "", 99, mine, thief.c, thief.dev)
	s.AddCut(own)
	own.Lift(thief.c, thief.dev)
	s.AddCut(own)
	if c, ok := s.Of(box.c.Owner); !ok || c.ID() != cut.ID() {
		t.Fatal("the thief lifted it")
	}
	// Neither does a co-owner alone, nor one counted twice.
	l = cut
	l.Lift(ann.c, ann.dev)
	l.Lift(ann.c, ann.dev)
	s.AddCut(l)
	if _, ok := s.Of(box.c.Owner); !ok {
		t.Fatal("one lifted it")
	}
	// A majority does, whoever hears of it in whatever order.
	l2 := cut
	l2.Lift(cem.c, cem.dev)
	s.AddCut(l2)
	if _, ok := s.Of(box.c.Owner); ok {
		t.Fatal("two of three didn't lift it")
	}
	s2 := &OwnerStore{Anchors: n.ta}
	s2.AddCut(l2)
	s2.AddCut(l)
	s2.AddCut(cut)
	if _, ok := s2.Of(box.c.Owner); ok {
		t.Fatal("another order, another answer")
	}
	// And it can be cut off again.
	if !s.AddCut(NewOwnerCut("box", "", 200, r1, bea.c, bea.dev)) {
		t.Fatal("not again")
	}
	if _, ok := s.Of(box.c.Owner); !ok {
		t.Fatal("not again")
	}
}

func TestRemovedCoOwner(t *testing.T) {
	n := newNet(t)
	ann, bea, cem := n.person("ann", nil), n.person("bea", nil), n.person("cem", nil)
	box := n.person("box", ann)
	r1 := NewRoll(5, []string{ann.c.Owner, bea.c.Owner, cem.c.Owner}, box.c, box.dev)
	r2 := NewRoll(9, []string{ann.c.Owner, bea.c.Owner}, box.c, box.dev)
	cut := NewOwnerCut("box", "", 1, r1, cem.c, cem.dev) // cem was removed
	s := &OwnerStore{Anchors: n.ta}
	s.AddRoll(r1)
	s.AddRoll(r2) // the machine alone says so
	s.AddCut(cut)
	if _, ok := s.Of(box.c.Owner); !ok {
		t.Fatal("the machine alone took a co-owner's right")
	}
	a := r2
	a.Sign(ann.c, ann.dev)
	s.AddRoll(a)
	b := r2
	b.Sign(bea.c, bea.dev)
	s.AddRoll(b)
	if _, ok := s.Of(box.c.Owner); ok {
		t.Fatal("who was removed still cuts it off")
	}
	if !s.AddCut(NewOwnerCut("box", "", 2, r1, ann.c, ann.dev)) {
		t.Fatal("ann is in both")
	}
	if _, ok := s.Of(box.c.Owner); !ok {
		t.Fatal("a co-owner with an older roll")
	}
	mob, _ := cert.SignMobileCert("phone", "wg-phone", ann.dev.PublicKeyHex(), []string{"member"}, time.Time{}, ann.oc, ann.key)
	if NewOwnerCut("box", "", 3, r1, mob, ann.dev).Verify(n.ta) == nil {
		t.Fatal("a phone cut it off")
	}
}
