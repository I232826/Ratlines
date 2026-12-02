package revocation

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"slices"
	"sort"
	"strings"
	"sync"

	"github.com/I232826/Ratlines/pkg/cert"
)

// A co-owned machine that's stolen (pkg/coown): whoever has it has its
// identity too, can give it other keys, add devices to it and let people in
// with it. So any of its co-owners cuts off the identity, everywhere, with
// all that came in through it; a majority of them lifts that. What proves
// who they are doesn't depend on the machine alone: it signed the list of
// them (Roll) while it was theirs, and a later list replaces it only if a
// majority of those in it signed that too.

// Signed is someone's signature with their device.
type Signed struct {
	Cert cert.Certificate `json:"cert"`
	Sig  string           `json:"sig"`
}

func sign(payload []byte, c cert.Certificate, k *cert.SigningIdentity) Signed {
	return Signed{Cert: c, Sig: hex.EncodeToString(ed25519.Sign(k.Private, payload))}
}

func (s Signed) ok(payload []byte) bool {
	k, err := cert.ParsePublicKey(s.Cert.SigningKey)
	b, err2 := hex.DecodeString(s.Sig)
	return err == nil && err2 == nil && s.Cert.Owner != "" && ed25519.Verify(k, payload, b)
}

// by are the people of who whose signatures count, each once.
func by(l []Signed, payload []byte, who []string, ta cert.TrustAnchors) int {
	seen := map[string]bool{}
	for _, s := range l {
		if !seen[s.Cert.Owner] && slices.Contains(who, s.Cert.Owner) && !s.Cert.Mobile && s.ok(payload) && s.Cert.Verify(ta) == nil {
			seen[s.Cert.Owner] = true
		}
	}
	return len(seen)
}

// Roll is who co-owns a machine.
type Roll struct {
	Owner   string   `json:"owner"` // the machine's identity
	Seq     int      `json:"seq"`   // in the machine's list
	Members []string `json:"members"`
	Machine Signed   `json:"machine"`          // the machine's
	Signed  []Signed `json:"signed,omitempty"` // the co-owners'
}

func (r Roll) payload() []byte {
	b, _ := json.Marshal(struct {
		Owner   string   `json:"owner"`
		Seq     int      `json:"seq"`
		Members []string `json:"members"`
	}{r.Owner, r.Seq, r.Members})
	return append([]byte("ratlines-roll\x00"), b...)
}

// ID names the roll.
func (r Roll) ID() string {
	h := sha256.Sum256(r.payload())
	return hex.EncodeToString(h[:12])
}

// NewRoll is the machine's statement.
func NewRoll(seq int, members []string, c cert.Certificate, k *cert.SigningIdentity) Roll {
	m := slices.Clone(members)
	sort.Strings(m)
	r := Roll{Owner: c.Owner, Seq: seq, Members: slices.Compact(m)}
	r.Machine = sign(r.payload(), c, k)
	return r
}

// Sign adds a co-owner's signature.
func (r *Roll) Sign(c cert.Certificate, k *cert.SigningIdentity) {
	r.Signed = append(slices.Clone(r.Signed), sign(r.payload(), c, k))
}

// Verify: the machine said so, at some time. (A retired key of its counts:
// who has the machine can retire it.)
func (r Roll) Verify(ta cert.TrustAnchors) error {
	switch {
	case r.Owner == "" || r.Machine.Cert.Owner != r.Owner || len(r.Members) == 0 || len(r.Members) > 64 || len(r.Signed) > 64:
		return errors.New("revocation: not a machine's owners")
	case slices.Contains(r.Members, r.Owner):
		return errors.New("revocation: a machine doesn't own itself")
	case !r.Machine.ok(r.payload()):
		return errors.New("revocation: the machine didn't sign its owners")
	}
	return r.Machine.Cert.Verify(ta.Ever())
}

// replaces: r is later than old, and a majority of those in old signed it.
func (r Roll) replaces(old Roll, ta cert.TrustAnchors) bool {
	return r.Owner == old.Owner && r.Seq > old.Seq && by(r.Signed, r.payload(), old.Members, ta.Ever())*2 > len(old.Members)
}

// OwnerCut cuts off a machine's identity.
type OwnerCut struct {
	Owner  string   `json:"owner"`
	Name   string   `json:"name"` // the machine, as its owners call it
	Reason string   `json:"reason,omitempty"`
	At     int64    `json:"at"`
	Roll   Roll     `json:"roll"`
	By     Signed   `json:"by"`
	Lifts  []Signed `json:"lifts,omitempty"`
}

func (c OwnerCut) payload() []byte {
	b, _ := json.Marshal(struct {
		Owner, Name, Reason, Roll string
		At                        int64
	}{c.Owner, c.Name, c.Reason, c.Roll.ID(), c.At})
	return append([]byte("ratlines-ownercut\x00"), b...)
}

// ID names the cut-off.
func (c OwnerCut) ID() string {
	h := sha256.Sum256(append(c.payload(), []byte(c.By.Cert.Owner)...))
	return hex.EncodeToString(h[:12])
}

func (c OwnerCut) liftPayload() []byte { return []byte("ratlines-lift\x00" + c.ID()) }

// NewOwnerCut is a co-owner's cut-off, with the roll that names them.
func NewOwnerCut(name, reason string, at int64, r Roll, c cert.Certificate, k *cert.SigningIdentity) OwnerCut {
	o := OwnerCut{Owner: r.Owner, Name: name, Reason: reason, At: at, Roll: r}
	o.Roll.Signed = nil // who they are is the machine's word then
	o.By = sign(o.payload(), c, k)
	return o
}

// Lift adds a co-owner's signature that it may come back.
func (c *OwnerCut) Lift(dc cert.Certificate, k *cert.SigningIdentity) {
	c.Lifts = append(slices.Clone(c.Lifts), sign(c.liftPayload(), dc, k))
}

// Lifters are the co-owners who lift it so far.
func (c OwnerCut) Lifters(ta cert.TrustAnchors) int {
	return by(c.Lifts, c.liftPayload(), c.Roll.Members, ta)
}

// LiftedBy reports whether owner lifts it.
func (c OwnerCut) LiftedBy(owner string) bool {
	return slices.ContainsFunc(c.Lifts, func(s Signed) bool { return s.Cert.Owner == owner && s.ok(c.liftPayload()) })
}

func (c OwnerCut) lifted(ta cert.TrustAnchors) bool { return c.Lifters(ta)*2 > len(c.Roll.Members) }

// Verify: one of the machine's co-owners cut it off.
func (c OwnerCut) Verify(ta cert.TrustAnchors) error {
	switch {
	case c.Owner != c.Roll.Owner || len(c.Lifts) > 64:
		return errors.New("revocation: that isn't about this machine")
	case !slices.Contains(c.Roll.Members, c.By.Cert.Owner):
		return errors.New("revocation: not by one of its owners")
	case c.By.Cert.Mobile || !c.By.ok(c.payload()):
		return errors.New("revocation: not signed by one of its owners")
	}
	if err := c.By.Cert.Verify(ta); err != nil {
		return err
	}
	return c.Roll.Verify(ta)
}

// OwnerStore is what a device knows of machines' owners and cut-offs. The
// same statements give the same answer on every device, in whatever order
// they came.
type OwnerStore struct {
	Anchors cert.TrustAnchors

	mu    sync.RWMutex
	rolls map[string]Roll     // by ID
	cuts  map[string]OwnerCut // by ID
	cut   map[string]string   // owner → the cut-off in force
}

// maxPerOwner bounds what's kept for one identity.
const maxPerOwner = 64

func (s *OwnerStore) init() {
	if s.rolls == nil {
		s.rolls, s.cuts, s.cut = map[string]Roll{}, map[string]OwnerCut{}, map[string]string{}
	}
}

// merge adds the signatures of b that a lacks (each person's once).
func merge(a, b []Signed, ok func(Signed) bool) ([]Signed, bool) {
	changed := false
	for _, x := range b {
		if ok(x) && !slices.ContainsFunc(a, func(y Signed) bool { return y.Cert.Owner == x.Cert.Owner }) {
			a, changed = append(slices.Clone(a), x), true
		}
	}
	return a, changed
}

// AddRoll takes in a roll (or more signatures on one): whether that's new.
func (s *OwnerStore) AddRoll(r Roll) bool {
	if r.Verify(s.Anchors) != nil {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.init()
	old, have := s.rolls[r.ID()]
	if !have {
		n := 0
		for _, o := range s.rolls {
			if o.Owner == r.Owner {
				n++
			}
		}
		if n >= maxPerOwner {
			return false
		}
		old = r
		old.Signed = nil
	}
	// Those in it sign it.
	merged, more := merge(old.Signed, r.Signed, func(x Signed) bool {
		return slices.Contains(r.Members, x.Cert.Owner) && !x.Cert.Mobile && x.ok(r.payload()) && x.Cert.Verify(s.Anchors.Ever()) == nil
	})
	if have && !more || len(merged) > 64 {
		return false
	}
	old.Signed = merged
	s.rolls[r.ID()] = old
	s.refresh()
	return true
}

// AddCut takes in a cut-off (or more lifts of one): whether that's new.
func (s *OwnerStore) AddCut(c OwnerCut) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.init()
	old, have := s.cuts[c.ID()]
	if !have {
		if c.Verify(s.Anchors) != nil {
			return false
		}
		// Each co-owner's newest only: nobody crowds out the others'.
		for id, o := range s.cuts {
			if o.Owner == c.Owner && o.By.Cert.Owner == c.By.Cert.Owner && o.Roll.ID() == c.Roll.ID() {
				if o.At >= c.At {
					return false
				}
				if !o.lifted(s.Anchors) {
					return false // in force already
				}
				delete(s.cuts, id)
			}
		}
		n := 0
		for _, o := range s.cuts {
			if o.Owner == c.Owner {
				n++
			}
		}
		if n >= maxPerOwner {
			return false
		}
		old = c
		old.Lifts = nil
	}
	lifts, more := merge(old.Lifts, c.Lifts, func(x Signed) bool {
		return slices.Contains(old.Roll.Members, x.Cert.Owner) && !x.Cert.Mobile && x.ok(old.liftPayload()) && x.Cert.Verify(s.Anchors) == nil
	})
	if have && !more {
		return false
	}
	old.Lifts = lifts
	s.cuts[old.ID()] = old
	s.refresh()
	return true
}

// refresh works out which identities are cut off. Callers hold s.mu.
func (s *OwnerStore) refresh() {
	s.cut = map[string]string{}
	for id, c := range s.cuts {
		if c.lifted(s.Anchors) {
			continue
		}
		stale := false
		for _, r := range s.rolls {
			// Its owners are others now, and the one who cut it off isn't
			// among them.
			if r.replaces(c.Roll, s.Anchors) && !slices.Contains(r.Members, c.By.Cert.Owner) {
				stale = true
			}
		}
		if !stale && (s.cut[c.Owner] == "" || id < s.cut[c.Owner]) {
			s.cut[c.Owner] = id
		}
	}
}

// CutOff is the cut-off in force that covers a certificate, if any: its
// owner's, or of whoever let them in.
func (s *OwnerStore) CutOff(c cert.Certificate) (OwnerCut, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, o := range c.Chain() {
		if id := s.cut[o]; id != "" {
			return s.cuts[id], true
		}
	}
	return OwnerCut{}, false
}

// Of is the cut-off in force of an identity, if any.
func (s *OwnerStore) Of(owner string) (OwnerCut, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	id := s.cut[owner]
	return s.cuts[id], id != ""
}

// All is what to pass on: rolls only those of machines in own (their
// owners and they themselves keep them going), every cut-off.
func (s *OwnerStore) All(own func(Roll) bool) ([]Roll, []OwnerCut) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	var rolls []Roll
	var cuts []OwnerCut
	for _, r := range s.rolls {
		if own(r) {
			rolls = append(rolls, r)
		}
	}
	for _, c := range s.cuts {
		cuts = append(cuts, c)
	}
	slices.SortFunc(rolls, func(a, b Roll) int { return strings.Compare(a.ID(), b.ID()) })
	slices.SortFunc(cuts, func(a, b OwnerCut) int { return strings.Compare(a.ID(), b.ID()) })
	return rolls, cuts
}
