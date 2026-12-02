package coown

import (
	"encoding/json"
	"errors"
	"time"
)

// The seal: the machine's state is noted when everyone decided it. What
// changes it afterwards, outside planned work, breaks it. It's broken for
// good, until everyone decides to seal it anew; nothing is locked, the
// co-owners are told (pkg/agent/seal.go; the fuse and proof are the TPM's).

// Seal is a machine's seal.
type Seal struct {
	Proposal string            `json:"proposal"`
	At       int64             `json:"at"`
	Measure  json.RawMessage   `json:"measure"` // the state it's compared with
	Silent   int               `json:"silent"`  // hours
	Accounts map[string]string `json:"accounts,omitempty"`
	Broken   []Break           `json:"broken,omitempty"`
	Changed  []Change          `json:"changed,omitempty"`
}

// Break is one way the seal was broken. Cause is the co-owner whose account
// it was ("": not known, so nobody is ruled out).
type Break struct {
	At    int64  `json:"at"`
	What  string `json:"what"`
	Cause string `json:"cause,omitempty"`
}

// Change is what planned work changed.
type Change struct {
	At       int64  `json:"at"`
	What     string `json:"what"`
	Proposal string `json:"proposal"`
}

// SealedEntry, BrokenEntry and ChangedEntry are the machine's steps.
type SealedEntry struct {
	Proposal string          `json:"proposal"`
	Measure  json.RawMessage `json:"measure"`
}

type BrokenEntry struct {
	What  string `json:"what"`
	Cause string `json:"cause,omitempty"`
}

type ChangedEntry struct {
	What    string          `json:"what"`
	Measure json.RawMessage `json:"measure"`
}

// updateTime is how long a decided update's changes count as planned.
const updateTime = 30 * time.Minute

// Planned is the decision that covers changes at a time ("": none).
func (s *State) Planned(at time.Time) string {
	now := at.UnixMilli()
	for _, o := range s.Proposals {
		if o.State != "passed" || now < o.Decided {
			continue
		}
		var d time.Duration
		switch p := o.Proposal; {
		case p.What == Service:
			d = time.Duration(p.Hours) * time.Hour
		case p.What == Do && (p.Do.Path == "/update" || p.Do.Path == "/machine/update"):
			d = updateTime
		default:
			continue
		}
		if now < o.Decided+d.Milliseconds() {
			return o.ID
		}
	}
	return ""
}

// ToSeal is the decision to seal that the machine hasn't carried out ("":
// none): the last one.
func (s *State) ToSeal() *Open {
	for i := len(s.Proposals) - 1; i >= 0; i-- {
		o := s.Proposals[i]
		if o.State == "passed" && o.Proposal.What == SealIt {
			if s.Seal != nil && s.Seal.Proposal == o.ID {
				return nil
			}
			return o
		}
	}
	return nil
}

func (s *State) sealStep(op Op, now int64) error {
	switch op.Kind {
	case Sealed:
		var e SealedEntry
		o := s.ToSeal()
		if json.Unmarshal(op.Body, &e) != nil || o == nil || e.Proposal != o.ID || len(e.Measure) == 0 {
			return errors.New("sealing it wasn't decided")
		}
		s.Seal = &Seal{Proposal: o.ID, At: now, Measure: e.Measure, Silent: o.Proposal.Hours, Accounts: o.Proposal.Accounts}
	case Broken:
		var e BrokenEntry
		if json.Unmarshal(op.Body, &e) != nil || s.Seal == nil || e.What == "" {
			return errors.New("there's no seal to break")
		}
		for _, b := range s.Seal.Broken {
			if b.What == e.What && b.Cause == e.Cause {
				return errors.New("that's known")
			}
		}
		s.Seal.Broken = append(s.Seal.Broken, Break{now, e.What, e.Cause})
	case Changed:
		var e ChangedEntry
		if json.Unmarshal(op.Body, &e) != nil || s.Seal == nil || len(e.Measure) == 0 {
			return errors.New("there's no seal")
		}
		id := s.Planned(time.UnixMilli(now))
		if id == "" {
			return errors.New("no work was planned")
		}
		s.Seal.Measure = e.Measure
		s.Seal.Changed = append(s.Seal.Changed, Change{now, e.What, id})
	}
	return nil
}
