package agent

import (
	mrand "math/rand/v2"
	"net/netip"

	"crypto/hmac"
	"github.com/I232826/Ratlines/pkg/node"
	"strings"

	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/I232826/Ratlines/pkg/p2p"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"time"

	"github.com/I232826/Ratlines/pkg/cert"
	"github.com/I232826/Ratlines/pkg/coord"
	"github.com/I232826/Ratlines/pkg/pair"
)

// Invites are friends invited from this device: each an invite code (in
// an installer, a link or a QR code) waiting for the friend's first
// device. When it comes, this device certifies the key the friend's
// device made, as the name and with the roles chosen here, without
// asking again: the invite was the decision. Each works once and ends
// after its days. Kept in invites.json.
type Invites struct {
	// claiming: invites this device is answering right now (by code ID).
	claiming map[string]bool
	// claimedBy: invites another of the owner's devices is answering, and
	// since when (a claim that led nowhere lapses after two minutes).
	claimedBy map[string]string
	claimedAt map[string]time.Time

	N        *node.Node
	Src      *coord.HTTPSource // with a coordinator: the meeting point
	P2P      *InviteNet        // without one: friends' devices come over libp2p
	Siblings *Siblings         // the owner's other devices know the invites too
	// Own answers requests to add one of the owner's own devices (set
	// by Pairing without a coordinator); ok: it was one.
	Own      func(p2p.InviteRequest) (p2p.InviteAnswer, bool)
	StateDir string
	Logger   *slog.Logger

	mu sync.Mutex
}

// InviteNet is what an invite into a network without a coordinator
// carries, and where this device answers.
type InviteNet struct {
	Node   *p2p.Node
	Gossip *p2p.Gossip
	Config P2PConfig
}

// ErrPrivate: nobody is invited into a private network.
var ErrPrivate = errors.New("this is your private network: only your own devices are in it. Start a network to share, and invite people there")

// Invite is one, as kept and shown.
type Invite struct {
	ID      string    `json:"id"`
	Code    string    `json:"code"`
	Name    string    `json:"name"`
	Roles   []string  `json:"roles"`
	Expires time.Time `json:"expires"`
	// Used: when the friend's device came, and as whom.
	Used   *time.Time `json:"used,omitempty"`
	Device string     `json:"device,omitempty"`
	Owner  string     `json:"owner,omitempty"`
}

func (iv *Invites) path() string { return filepath.Join(iv.StateDir, "invites.json") }

func (iv *Invites) load() []Invite {
	var out []Invite
	if raw, err := os.ReadFile(iv.path()); err == nil {
		_ = json.Unmarshal(raw, &out)
	}
	return out
}

func (iv *Invites) save(l []Invite) error {
	var owners []string
	for _, inv := range l {
		if inv.Owner != "" {
			owners = append(owners, inv.Owner)
		}
	}
	iv.noteInvited(owners)
	raw, _ := json.MarshalIndent(l, "", "  ")
	return os.WriteFile(iv.path(), raw, 0o600)
}

// Invited are the people this owner's devices let in, for good (invites
// themselves are gone after a while): if the owner's key is replaced,
// they stay in.
func (iv *Invites) Invited() []string {
	var out []string
	if raw, err := os.ReadFile(filepath.Join(iv.StateDir, "invited-owners.json")); err == nil {
		json.Unmarshal(raw, &out)
	}
	return out
}

func (iv *Invites) noteInvited(owners []string) {
	have := iv.Invited()
	n := len(have)
	for _, o := range owners {
		if !slices.Contains(have, o) {
			have = append(have, o)
		}
	}
	if len(have) > n {
		raw, _ := json.MarshalIndent(have, "", "  ")
		_ = os.WriteFile(filepath.Join(iv.StateDir, "invited-owners.json"), raw, 0o600)
	}
}

func (iv *Invites) main() (pair.Main, error) {
	o, err := cert.LoadOwnerIdentity(iv.StateDir)
	if err != nil {
		return pair.Main{}, errors.New("this device doesn't carry your identity, so it can't invite")
	}
	return pair.Main{Src: iv.Src, Owner: o}, nil
}

// Start wires the invites up: answering over libp2p without a coordinator,
// and sharing them with the owner's other devices.
func (iv *Invites) Start(ctx context.Context) {
	if iv.P2P != nil {
		iv.P2P.Node.HandleInvites(iv.answer)
	}
	if iv.Siblings != nil {
		iv.Siblings.Share("/v1/sibling/invites", func() any { return iv.List() })
		iv.Siblings.Share("/v1/sibling/invited-owners", func() any { return iv.Invited() })
		iv.Siblings.Answer("/v1/sibling/invite-claim/", iv.claimed)
	}
	go iv.Run(ctx)
}

// answer is a friend's device asking over libp2p.
func (iv *Invites) answer(req p2p.InviteRequest) p2p.InviteAnswer {
	if iv.Own != nil {
		if a, ok := iv.Own(req); ok {
			return a // one of the owner's own devices (Pairing)
		}
	}
	iv.mu.Lock()
	defer iv.mu.Unlock()
	l := iv.load()
	for i, inv := range l {
		code, err := pair.Parse(inv.Code)
		if err != nil || code.ID() != req.ID {
			continue
		}
		switch {
		case inv.Used != nil:
			return p2p.InviteAnswer{Error: "that invite was used already"}
		case time.Now().After(inv.Expires):
			return p2p.InviteAnswer{Error: "that invite has expired"}
		case !hmac.Equal([]byte(req.Join.MAC), []byte(code.JoinMAC(req.Join))):
			return p2p.InviteAnswer{Error: "that's not the invite's secret"}
		}
		if by := iv.claimedBy[req.ID]; by != "" && time.Since(iv.claimedAt[req.ID]) < 2*time.Minute {
			return p2p.InviteAnswer{Error: "that invite was used already"}
		}
		o, err := cert.LoadOwnerIdentity(iv.StateDir)
		if err != nil {
			return p2p.InviteAnswer{Error: p2p.ErrInviteUnknown}
		}
		// Ask the owner's other devices first: only one of them answers.
		if !iv.claim(req.ID) {
			return p2p.InviteAnswer{Error: "that invite was used already"}
		}
		l = iv.load() // as it is now, after asking
		i = slices.IndexFunc(l, func(m Invite) bool { return m.ID == inv.ID })
		if i < 0 || l[i].Used != nil {
			return p2p.InviteAnswer{Error: "that invite was used already"}
		}
		oc, err := cert.InviteOwnerCert(inv.Name, req.Join.OwnerKey, inv.Roles, time.Time{}, o.Cert, o.Key)
		if err != nil {
			return p2p.InviteAnswer{Error: err.Error()}
		}
		t := time.Now().UTC()
		l[i].Used, l[i].Device, l[i].Owner = &t, req.Join.Name, oc.Owner
		_ = iv.save(l)
		iv.Logger.Info("a friend took the invite", "name", inv.Name, "device", req.Join.Name)
		return p2p.InviteAnswer{OwnerCert: &oc, MAC: code.InviteMAC(oc), MeshIP: iv.freeIP()}
	}
	return p2p.InviteAnswer{Error: p2p.ErrInviteUnknown}
}

// merge takes in what another of the owner's devices knows: invites made
// there, and which were used.
func (iv *Invites) merge(theirs []Invite) {
	iv.mu.Lock()
	defer iv.mu.Unlock()
	l := iv.load()
	changed := false
	for _, t := range theirs {
		i := slices.IndexFunc(l, func(m Invite) bool { return m.ID == t.ID })
		switch {
		case i < 0:
			l = append(l, t)
			changed = true
		case l[i].Used == nil && t.Used != nil:
			l[i].Used, l[i].Device, l[i].Owner = t.Used, t.Device, t.Owner
			changed = true
		}
	}
	if changed {
		_ = iv.save(l)
	}
}

// List is GET /invites (recent ones; used and expired ones a while longer).
func (iv *Invites) List() any {
	iv.mu.Lock()
	defer iv.mu.Unlock()
	l := iv.load()
	if l == nil {
		l = []Invite{}
	}
	return l
}

// Create is POST /invites: a friend, as name, with roles (at most this
// owner's), for days.
func (iv *Invites) Create(ctx context.Context, name string, roles []string, days int) (any, error) {
	return iv.create(ctx, name, roles, days)
}

func (iv *Invites) create(ctx context.Context, name string, roles []string, days int) (Invite, error) {
	if iv.P2P != nil && iv.P2P.Config.Private != "" {
		return Invite{}, ErrPrivate
	}
	if days <= 0 || days > 7 {
		days = 3
	}
	if err := cert.ValidOwnerName(name); err != nil {
		return Invite{}, err
	}
	m, err := iv.main()
	if err != nil {
		return Invite{}, err
	}
	if len(roles) == 0 {
		return Invite{}, errors.New("which roles?")
	}
	for _, r := range roles {
		if !slices.Contains(m.Owner.Cert.Roles, r) {
			return Invite{}, fmt.Errorf("you can't give %q: you don't have it", r)
		}
	}
	var code pair.Code
	if iv.P2P != nil {
		code = pair.NewCode("")
		code.Invite = true
		code.P2P = iv.P2PNetwork(m.Owner.Cert.Owner)
	} else {
		if iv.Src == nil {
			return Invite{}, errors.New("inviting needs the network")
		}
		code = pair.NewCode(iv.Src.BaseURL())
		code.Invite = true
		if err := m.OpenInvite(ctx, code, days); err != nil {
			return Invite{}, err
		}
	}
	h := sha256.Sum256([]byte(code.String()))
	inv := Invite{ID: hex.EncodeToString(h[:6]), Code: code.String(), Name: name, Roles: roles, Expires: time.Now().Add(time.Duration(days) * 24 * time.Hour).UTC()}
	iv.mu.Lock()
	defer iv.mu.Unlock()
	l := append(iv.load(), inv)
	return inv, iv.save(l)
}

// Cancel is DELETE /invites/{id}: the code stops working here (the
// coordinator's slot runs out by itself).
func (iv *Invites) Cancel(id string) error {
	iv.mu.Lock()
	defer iv.mu.Unlock()
	l := iv.load()
	n := len(l)
	l = slices.DeleteFunc(l, func(i Invite) bool { return i.ID == id })
	if len(l) == n {
		return errors.New("no such invite")
	}
	return iv.save(l)
}

// Run answers friends' devices as they come, every few seconds.
func (iv *Invites) Run(ctx context.Context) {
	t := time.NewTicker(4 * time.Second)
	defer t.Stop()
	for n := 0; ; n++ {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		if iv.Siblings != nil && n%5 == 0 { // every 20 seconds
			iv.Siblings.EachStationary(ctx, "/v1/sibling/invites", func(_ string, raw json.RawMessage) {
				var theirs []Invite
				if json.Unmarshal(raw, &theirs) == nil {
					iv.merge(theirs)
				}
			})
		}
		if iv.Src != nil {
			iv.step(ctx)
		}
	}
}

func (iv *Invites) step(ctx context.Context) {
	iv.mu.Lock()
	l := iv.load()
	iv.mu.Unlock()
	now := time.Now()
	changed := false
	var keep []Invite
	for _, inv := range l {
		if inv.Used != nil || now.After(inv.Expires) {
			if now.Sub(inv.Expires) < 7*24*time.Hour { // shown a while, then gone
				keep = append(keep, inv)
			} else {
				changed = true
			}
			continue
		}
		code, err := pair.Parse(inv.Code)
		if err != nil {
			continue
		}
		m, err := iv.main()
		if err != nil {
			keep = append(keep, inv)
			continue
		}
		j, err := m.Pending(ctx, code)
		if err != nil {
			// Gone at the coordinator (it restarted): open it again.
			days := int(time.Until(inv.Expires).Hours()/24) + 1
			_ = m.OpenInvite(ctx, code, min(days, 7))
			keep = append(keep, inv)
			continue
		}
		if j != nil && j.OwnerKey != "" {
			oc, err := m.ApproveInvite(ctx, code, *j, inv.Name, inv.Roles)
			if err != nil && strings.Contains(err.Error(), "answered already") {
				t := now.UTC() // another of the owner's devices let them in
				inv.Used = &t
				changed = true
			} else if err != nil {
				iv.Logger.Warn("invite", "name", inv.Name, "err", err)
			} else {
				t := now.UTC()
				inv.Used, inv.Device, inv.Owner = &t, j.Name, oc.Owner
				changed = true
				iv.Logger.Info("a friend took the invite", "name", inv.Name, "device", j.Name)
			}
		}
		keep = append(keep, inv)
	}
	if changed {
		iv.mu.Lock()
		// Keep invites made meanwhile.
		cur := iv.load()
		for _, c := range cur {
			if !slices.ContainsFunc(keep, func(k Invite) bool { return k.ID == c.ID }) && !slices.ContainsFunc(l, func(o Invite) bool { return o.ID == c.ID }) {
				keep = append(keep, c)
			}
		}
		_ = iv.save(keep)
		iv.mu.Unlock()
	}
}

// freeIP is an address in this device's /24 that no device in its view
// of the network uses.
func (iv *Invites) freeIP() string {
	if iv.N == nil {
		return ""
	}
	me, err := netip.ParseAddr(iv.N.Status().MeshIP)
	if err != nil || !me.Is4() {
		return ""
	}
	used := map[string]bool{}
	for _, d := range iv.N.Network().Devices {
		used[d.MeshIP] = true
	}
	b := me.As4()
	var free []string
	for h := 2; h < 255; h++ {
		b[3] = byte(h)
		if a := netip.AddrFrom4(b).String(); !used[a] {
			free = append(free, a)
		}
	}
	if len(free) == 0 {
		return ""
	}
	return iv.N.ToNet(free[mrand.IntN(len(free))]) // as the network knows it
}

// claim asks every other device of the owner that answers whether this one
// may answer the invite (code ID). Called with iv.mu held; it lets go
// while asking.
func (iv *Invites) claim(id string) bool {
	if iv.Siblings == nil {
		return true
	}
	if iv.claiming == nil {
		iv.claiming = map[string]bool{}
	}
	iv.claiming[id] = true
	iv.mu.Unlock()
	ok := true
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	iv.Siblings.Each(ctx, "/v1/sibling/invite-claim/"+id, func(_ string, raw json.RawMessage) {
		var v struct {
			OK bool `json:"ok"`
		}
		if json.Unmarshal(raw, &v) == nil && !v.OK {
			ok = false
		}
	})
	cancel()
	iv.mu.Lock()
	delete(iv.claiming, id)
	return ok && (iv.claimedBy[id] == "" || time.Since(iv.claimedAt[id]) >= 2*time.Minute)
}

// claimed answers another of the owner's devices asking to answer an
// invite: yes, unless it was used here, or this device is answering it
// itself (then the lower device name goes first).
func (iv *Invites) claimed(device, id string) any {
	iv.mu.Lock()
	defer iv.mu.Unlock()
	for _, inv := range iv.load() {
		if code, err := pair.Parse(inv.Code); err == nil && code.ID() == id && inv.Used != nil {
			return map[string]bool{"ok": false}
		}
	}
	if iv.claiming[id] && iv.N != nil && iv.N.Status().Name < device {
		return map[string]bool{"ok": false}
	}
	if by := iv.claimedBy[id]; by != "" && by != device && time.Since(iv.claimedAt[id]) < 2*time.Minute {
		return map[string]bool{"ok": false}
	}
	if iv.claimedBy == nil {
		iv.claimedBy, iv.claimedAt = map[string]string{}, map[string]time.Time{}
	}
	iv.claimedBy[id], iv.claimedAt[id] = device, time.Now()
	return map[string]bool{"ok": true}
}

// P2PNetwork is what a new device needs to reach the network without a
// coordinator: the network key, where owner's devices are, the anchors
// and the policy.
func (iv *Invites) P2PNetwork(owner string) *pair.P2PNetwork {
	policy, _ := json.Marshal(iv.P2P.Config.Policy)
	boot := slices.DeleteFunc(append(iv.P2P.Gossip.OwnerAddrs(owner), iv.P2P.Config.Bootstrap...), func(a string) bool {
		return strings.HasPrefix(a, "/ip4/127.") || strings.HasPrefix(a, "/ip6/::1/") // useless to anyone else
	})
	slices.Sort(boot)
	return &pair.P2PNetwork{NetworkKey: iv.P2P.Config.NetworkKey, Bootstrap: slices.Compact(boot), Anchors: iv.P2P.Config.TrustAnchors, Policy: policy, Private: iv.P2P.Config.Private}
}

// FreeIP is a free mesh address next to this device's.
func (iv *Invites) FreeIP() string { return iv.freeIP() }
