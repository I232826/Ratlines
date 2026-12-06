package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/I232826/Ratlines/pkg/agentapi"
	"github.com/I232826/Ratlines/pkg/node"
)

// SeenBook remembers every device this one has seen and when it last
// heard from it (its last WireGuard handshake), so a machine that's
// switched off stays in the list as "last seen …" instead of vanishing
// once the network forgets it. Revoked devices drop out.
type SeenBook struct {
	Path string // seen.json in the state dir
	N    *node.Node

	mu     sync.Mutex
	got    map[string]SeenDevice
	forgot map[string]time.Time // the owner took these out: not back from siblings with older news
	self   func() string        // this device's name
}

// SeenDevice is a device as last seen.
type SeenDevice = agentapi.SeenDevice

func (b *SeenBook) load() {
	if b.got != nil {
		return
	}
	b.got, b.forgot = map[string]SeenDevice{}, map[string]time.Time{}
	if raw, err := os.ReadFile(b.Path); err == nil {
		json.Unmarshal(raw, &b.got)
	}
	if raw, err := os.ReadFile(b.forgotPath()); err == nil {
		json.Unmarshal(raw, &b.forgot)
	}
}

func (b *SeenBook) forgotPath() string {
	return b.Path[:len(b.Path)-len(filepath.Ext(b.Path))] + "-forgotten.json"
}

// Learn takes in what another of the owner's devices has seen: a device
// that was off all the time this one has been in the network is listed
// here too. The later sighting wins.
func (b *SeenBook) Learn(theirs map[string]SeenDevice) {
	nw := b.N.Network()
	self := ""
	if b.self != nil {
		self = b.self()
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	b.load()
	changed := false
	for name, t := range theirs {
		if name == "" || name != t.Name || name == self || t.PublicKey == "" || nw.IsRevoked(t.PublicKey) {
			continue
		}
		if at, ok := b.forgot[name]; ok && !t.LastSeen.After(at) {
			continue
		}
		mine, ok := b.got[name]
		switch {
		case !ok:
		case mine.PublicKey != t.PublicKey && t.LastSeen.After(mine.LastSeen):
		case mine.PublicKey == t.PublicKey && t.LastSeen.After(mine.LastSeen):
			if d, on := nw.Device(name); on && d.PublicKey == mine.PublicKey {
				mine.LastSeen = t.LastSeen // the network's view stays, the sighting is newer
				t = mine
			}
		default:
			continue
		}
		b.got[name] = t
		changed = true
	}
	if changed {
		b.save()
	}
}

// Sync asks the owner's other devices what they've seen, at once (again
// soon while none answers) and then every ten minutes, until ctx ends; and answers them.
func (b *SeenBook) Sync(ctx context.Context, sib *Siblings) {
	sib.Share("/v1/sibling/seen", func() any { return b.All() })
	for ctx.Err() == nil {
		heard := false
		sib.Each(ctx, "/v1/sibling/seen", func(_ string, raw json.RawMessage) {
			var theirs map[string]SeenDevice
			if json.Unmarshal(raw, &theirs) == nil {
				b.Learn(theirs)
				heard = true
			}
		})
		if heard {
			sleepCtx(ctx, 10*time.Minute)
		} else {
			sleepCtx(ctx, 15*time.Second) // none reachable yet
		}
	}
}

// Note takes in what this device sees now.
func (b *SeenBook) Note() {
	nw := b.N.Network()
	st := b.N.Status()
	hs := map[string]time.Time{}
	for _, p := range st.Peers {
		hs[p.Name] = p.LastHandshake
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	b.load()
	changed := false
	for _, d := range nw.Devices {
		if d.Name == st.Name {
			continue
		}
		s := b.got[d.Name]
		if s.PublicKey != "" && s.PublicKey != d.PublicKey {
			s = SeenDevice{} // the name went to another device
		}
		s.Name, s.PublicKey, s.MeshIP, s.Roles = d.Name, d.PublicKey, d.MeshIP, d.Roles
		s.Owner, s.OwnerName, s.Mobile, s.Quiet = d.Owner, d.OwnerName, d.Mobile, d.Quiet
		if t := hs[d.Name]; t.After(s.LastSeen) {
			s.LastSeen = t
		}
		if old, ok := b.got[d.Name]; !ok || old.LastSeen != s.LastSeen || old.MeshIP != s.MeshIP || old.Quiet != s.Quiet || old.Owner != s.Owner {
			changed = true
		}
		b.got[d.Name] = s
	}
	for name, s := range b.got {
		if nw.IsRevoked(s.PublicKey) {
			delete(b.got, name)
			changed = true
		}
	}
	if changed {
		b.save()
	}
}

func (b *SeenBook) save() error {
	raw, _ := json.MarshalIndent(b.got, "", "  ")
	tmp := b.Path + ".new"
	if err := os.WriteFile(tmp, raw, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, b.Path)
}

// Forget takes a device that's off out of the list. It's back when it's
// seen again.
func (b *SeenBook) Forget(name string) error {
	if _, on := b.N.Network().Device(name); on {
		return fmt.Errorf("%s is in the network now", name)
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	b.load()
	if _, ok := b.got[name]; !ok {
		return fmt.Errorf("no device called %s in the list", name)
	}
	delete(b.got, name)
	b.forgot[name] = time.Now()
	if raw, err := json.Marshal(b.forgot); err == nil {
		os.WriteFile(b.forgotPath(), raw, 0o600)
	}
	return b.save()
}

// All is every device remembered.
func (b *SeenBook) All() map[string]SeenDevice {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.load()
	out := make(map[string]SeenDevice, len(b.got))
	for k, v := range b.got {
		out[k] = v
	}
	return out
}

// Run takes notes every half minute until ctx ends.
func (b *SeenBook) Run(ctx context.Context) {
	t := time.NewTicker(30 * time.Second)
	defer t.Stop()
	for {
		b.Note()
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// NewSeenBook keeps the book in stateDir (and makes it the one
// unreachable() asks).
func NewSeenBook(n *node.Node, stateDir string) *SeenBook {
	b := &SeenBook{N: n, Path: filepath.Join(stateDir, "seen.json")}
	b.self = func() string { return n.Status().Name }
	seenBook = b
	return b
}

// seenBook is this agent's book (one per agent process).
var seenBook *SeenBook

// notThere says why name isn't in the network's view right now: offline
// (when it was last seen), or unknown. owner, if set, must be its owner
// for "offline" (else it isn't theirs to ask about).
func notThere(name, owner, unknown string) error {
	if b := seenBook; b != nil {
		if s, ok := b.All()[name]; ok && (owner == "" || s.Owner == owner) {
			if s.LastSeen.IsZero() {
				return fmt.Errorf("%s is offline", name)
			}
			return fmt.Errorf("%s is offline (last seen %s)", name, agoText(time.Since(s.LastSeen)))
		}
	}
	return errors.New(unknown)
}

// agoText is a duration as people say it ("3 min ago").
func agoText(d time.Duration) string {
	switch {
	case d < time.Minute:
		return "just now"
	case d < time.Hour:
		return fmt.Sprintf("%d min ago", int(d.Minutes()))
	case d < 48*time.Hour:
		return fmt.Sprintf("%d h ago", int(d.Hours()))
	}
	return fmt.Sprintf("%d days ago", int(d.Hours()/24))
}
