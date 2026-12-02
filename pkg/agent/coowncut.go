package agent

import (
	"encoding/json"
	"errors"
	"slices"
	"time"

	"github.com/I232826/Ratlines/pkg/cert"
	"github.com/I232826/Ratlines/pkg/coown"
	"github.com/I232826/Ratlines/pkg/revocation"
)

// Cutting a co-owned machine off in the whole network (revocation/owners.go
// has what every device checks). The machine says who its owners are, each
// time they change; its co-owners' computers sign that too, once their copy
// of its list agrees.

func memberIDs(s *coown.State) []string {
	var out []string
	for _, m := range s.Members {
		out = append(out, m.Owner)
	}
	slices.Sort(out)
	return out
}

// keepRolls makes this machine's roll when its owners changed, and signs
// those of the machines this device's owner co-owns.
func (c *CoOwn) keepRolls() {
	me := c.Peer.DeviceCert()
	if c.Gossip == nil || me == nil {
		return
	}
	c.mu.Lock()
	var members []string
	if c.state.Active && c.state.Ended == "" && !c.local.Own {
		members = memberIDs(c.state)
	}
	seq := len(c.list)
	type job struct {
		owner   string
		key     string
		members []string
	}
	var jobs []job
	for _, m := range c.known {
		// Those left sign that someone is gone; who isn't in it doesn't.
		if m.state != nil && m.state.Is(me.Owner) && !m.state.Is(m.Cert.Owner) {
			jobs = append(jobs, job{m.Cert.Owner, m.Key, memberIDs(m.state)})
		}
	}
	c.mu.Unlock()
	if len(members) > 0 {
		newest := revocation.Roll{Seq: -1}
		for _, r := range c.Gossip.Rolls(me.Owner) {
			if r.Seq > newest.Seq && r.Machine.Cert.SigningKey == me.SigningKey {
				newest = r
			}
		}
		if !slices.Equal(newest.Members, members) {
			c.Gossip.AddRoll(revocation.NewRoll(seq, members, *me, c.Signer))
		}
	}
	for _, j := range jobs {
		for _, r := range c.Gossip.Rolls(j.owner) {
			if r.Machine.Cert.SigningKey != j.key || !slices.Equal(r.Members, j.members) ||
				slices.ContainsFunc(r.Signed, func(s revocation.Signed) bool { return s.Cert.Owner == me.Owner }) {
				continue
			}
			r.Sign(*me, c.Signer)
			c.Gossip.AddRoll(r)
		}
	}
}

func (c *CoOwn) copyOf(device string) *coownCopy {
	for _, m := range c.known {
		if m.Device == device {
			return m
		}
	}
	return nil
}

// cutOff cuts a machine off in the whole network (done: it did, or can't);
// without a roll that names this device's owner, the machine itself is
// asked (a step).
func (c *CoOwn) cutOff(device string, me *cert.Certificate, body json.RawMessage) (any, bool, error) {
	if c.Gossip == nil {
		return nil, false, nil
	}
	c.mu.Lock()
	m := c.copyOf(device)
	if m == nil || m.state == nil || !m.state.Is(me.Owner) {
		c.mu.Unlock()
		return nil, false, nil
	}
	owner, key := m.Cert.Owner, m.Key
	c.mu.Unlock()
	if _, ok := c.Gossip.OwnerCut(owner); ok {
		return nil, true, errors.New("it's cut off already")
	}
	best := revocation.Roll{Seq: -1}
	for _, r := range c.Gossip.Rolls(owner) {
		if r.Seq > best.Seq && r.Machine.Cert.SigningKey == key && slices.Contains(r.Members, me.Owner) {
			best = r
		}
	}
	if best.Seq < 0 {
		return nil, false, nil
	}
	var why struct{ Reason string }
	json.Unmarshal(body, &why)
	cut := revocation.NewOwnerCut(device, why.Reason, time.Now().UnixMilli(), best, *me, c.Signer)
	if !c.Gossip.AddOwnerCut(cut) {
		if err := cut.Verify(c.Anchors); err != nil {
			return nil, true, err
		}
		return nil, true, errors.New("that didn't count")
	}
	c.Logger.Warn("cut off a co-owned machine in the whole network", "machine", device)
	return map[string]any{"id": cut.ID(), "delivered": true}, true, nil
}

// lift signs that a machine may come back; a majority of its co-owners
// together bring it back.
func (c *CoOwn) lift(device string, me *cert.Certificate) (any, error) {
	if c.Gossip == nil {
		return nil, errors.New("not in this network")
	}
	c.mu.Lock()
	m := c.copyOf(device)
	owner := ""
	if m != nil {
		owner = m.Cert.Owner
	}
	c.mu.Unlock()
	cut, ok := c.Gossip.OwnerCut(owner)
	if !ok {
		return nil, errors.New("it isn't cut off")
	}
	if !slices.Contains(cut.Roll.Members, me.Owner) {
		return nil, errors.New("only its co-owners bring it back")
	}
	cut.Lift(*me, c.Signer)
	if !c.Gossip.AddOwnerCut(cut) {
		return nil, errors.New("you said so already")
	}
	return map[string]any{"id": cut.ID(), "delivered": true}, nil
}

func (c *CoOwn) cutView(m *coownCopy, me string) *CoOwnCut {
	if c.Gossip == nil {
		return nil
	}
	cut, ok := c.Gossip.OwnerCut(m.Cert.Owner)
	if !ok {
		return nil
	}
	return &CoOwnCut{By: cut.By.Cert.Owner, At: cut.At, Lifts: cut.Lifters(c.Anchors), Need: len(cut.Roll.Members)/2 + 1, Mine: cut.LiftedBy(me)}
}
