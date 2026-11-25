package agent

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"time"

	"ratlines/pkg/cert"
	"ratlines/pkg/coord"
	"ratlines/pkg/pair"
)

// Invites are friends invited from this device: each an invite code (in
// an installer, a link or a QR code) waiting for the friend's first
// device. When it comes, this device certifies the key the friend's
// device made, as the name and with the roles chosen here, without
// asking again: the invite was the decision. Each works once and ends
// after its days. Kept in invites.json.
type Invites struct {
	Src      *coord.HTTPSource
	StateDir string
	Logger   *slog.Logger

	mu sync.Mutex
}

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
	raw, _ := json.MarshalIndent(l, "", "  ")
	return os.WriteFile(iv.path(), raw, 0o600)
}

func (iv *Invites) main() (pair.Main, error) {
	o, err := cert.LoadOwnerIdentity(iv.StateDir)
	if err != nil {
		return pair.Main{}, errors.New("this device doesn't carry your identity, so it can't invite")
	}
	return pair.Main{Src: iv.Src, Owner: o}, nil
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
	code := pair.NewCode(iv.Src.BaseURL())
	code.Invite = true
	if err := m.OpenInvite(ctx, code, days); err != nil {
		return Invite{}, err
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
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		iv.step(ctx)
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
			if err != nil {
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
