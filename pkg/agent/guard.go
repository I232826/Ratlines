package agent

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"time"

	"github.com/I232826/Ratlines/pkg/agentapi"
	"github.com/I232826/Ratlines/pkg/autopanic"
	"github.com/I232826/Ratlines/pkg/node"
	"github.com/I232826/Ratlines/pkg/roles"
)

// Guard runs autopanic for one device: it reads this device's settings
// from the network's policy, turns what the node observes into events,
// and carries out what the engine decides.
type Guard struct {
	eng    *autopanic.Engine
	n      *node.Node
	api    *agentapi.Server
	logger *slog.Logger
	// Supports names the triggers this platform can observe: a Linux
	// server never sees unlocks or SIM cards, so those must not run.
	supports map[string]bool
	// Wipe destroys the keys and stops (no network involved).
	Wipe func()
	// Notify, if set, tells the user (Android notifications).
	Notify func(title, text string)
	// SSID, if set, returns the Wi-Fi network currently joined.
	SSID func() string
	// Router, if set, returns the hardware address of the router this
	// machine is behind now ("" if none); Home keeps the ones it's been
	// reached behind. Both are needed for the "moved" trigger.
	Router func() string
	Home   *HomeBook

	// Contact, if set, is when this device last heard from the network
	// by other means (decentralized mode: gossip received).
	Contact func() time.Time
	// Dir, if set, keeps this machine's own rules (autopanic.json): the
	// owner's, over what its roles say.
	Dir string

	mu             sync.Mutex
	sawQuarantined bool
	rx             map[string]int64 // received bytes per peer, last step
}

// LinuxTriggers are what a Linux device can observe.
var LinuxTriggers = []string{"unseen", "untrusted", "moved"}

// AllTriggers are what the Android app observes.
var AllTriggers = []string{"unseen", "untrusted", "no_unlock", "sim_change", "failed_unlocks"}

// NewGuard makes a guard for node n, acting through api.
func NewGuard(n *node.Node, api *agentapi.Server, supports []string, logger *slog.Logger) *Guard {
	g := &Guard{eng: autopanic.New(roles.Autopanic{}, nil), n: n, api: api, logger: logger, supports: map[string]bool{}}
	for _, s := range supports {
		g.supports[s] = true
	}
	api.Autopanic = g
	return g
}

func (g *Guard) ownPath() string { return filepath.Join(g.Dir, "autopanic.json") }

// Own is this machine's own rules (nil: its roles' only).
func (g *Guard) Own() *roles.Autopanic {
	if g.Dir == "" {
		return nil
	}
	raw, err := os.ReadFile(g.ownPath())
	if err != nil {
		return nil
	}
	var a roles.Autopanic
	if json.Unmarshal(raw, &a) != nil {
		return nil
	}
	return &a
}

// SetOwn sets this machine's own rules; nil goes back to its roles'.
func (g *Guard) SetOwn(a *roles.Autopanic) error {
	if g.Dir == "" {
		return errors.New("this machine keeps no rules of its own")
	}
	if a == nil {
		if err := os.Remove(g.ownPath()); err != nil && !os.IsNotExist(err) {
			return err
		}
		g.logger.Info("autopanic: back to what the roles say")
		return nil
	}
	if err := a.Validate(); err != nil {
		return err
	}
	raw, _ := json.MarshalIndent(a, "", "  ")
	if err := writeFileAtomic(g.ownPath(), raw, 0o600); err != nil {
		return err
	}
	g.logger.Info("autopanic: this machine's own rules set")
	return nil
}

// Note passes an event the platform observed (unlock, SIM, ...).
func (g *Guard) Note(ev autopanic.Event) { g.eng.Note(ev) }

// Cancel is the owner saying all is well.
func (g *Guard) Cancel() {
	g.eng.Cancel()
	g.logger.Info("autopanic: cancelled by the owner")
}

// GuardStatus is what /autopanic shows.
type GuardStatus struct {
	Settings roles.Autopanic `json:"settings"`
	autopanic.State
}

// Status reports the settings in force and any countdowns.
func (g *Guard) Status() any {
	return GuardStatus{Settings: g.eng.Config(), State: g.eng.State()}
}

// Run checks every 10 s until ctx ends.
func (g *Guard) Run(ctx context.Context) {
	t := time.NewTicker(10 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		g.step(ctx)
	}
}

func (g *Guard) step(ctx context.Context) {
	st := g.n.Status()
	net := g.n.Network()
	cfg := net.Policy.AutopanicFor(st.Roles)
	if own := g.Own(); own != nil {
		cfg = cfg.Over(*own)
	}
	// Only what this platform can observe.
	if !g.supports["no_unlock"] {
		cfg.NoUnlock = nil
	}
	if !g.supports["sim_change"] {
		cfg.SimChange = nil
	}
	if !g.supports["failed_unlocks"] {
		cfg.FailedUnlocks = nil
	}
	if !g.supports["untrusted"] {
		cfg.Untrusted = nil
	}
	if !g.supports["moved"] || g.Router == nil || g.Home == nil {
		cfg.Moved = nil
	}
	g.eng.SetConfig(cfg)

	// Seen means fresh evidence of contact, not just a recent handshake
	// (one stays "recent" for minutes after the cable is pulled):
	//   - a peer sent us something since the last step (keepalives every
	//     25 s keep live tunnels talking);
	//   - with a coordinator, a sync that worked just now;
	//   - decentralized, gossip received just now.
	seen := false
	if g.api.Mode == "coordinator" && st.LastError == "" && !st.LastSync.IsZero() && time.Since(st.LastSync) < 30*time.Second {
		seen = true
	}
	if g.Contact != nil && time.Since(g.Contact()) < 30*time.Second {
		seen = true
	}
	trusted := false
	g.mu.Lock()
	if g.rx == nil {
		g.rx = map[string]int64{}
	}
	for _, p := range st.Peers {
		before, known := g.rx[p.Name]
		g.rx[p.Name] = p.RxBytes
		if !known || p.RxBytes <= before {
			continue
		}
		seen = true
		if !p.Relayed && slices.Contains(cfg.TrustedDevices, p.Name) {
			trusted = true
		}
	}
	g.mu.Unlock()
	if g.SSID != nil && len(cfg.TrustedWiFi) > 0 && slices.Contains(cfg.TrustedWiFi, g.SSID()) {
		trusted = true
	}
	if seen {
		g.eng.Note(autopanic.Seen)
	}
	// Home: the routers it's been reached behind (its first one too,
	// before anyone reached it).
	if g.Router != nil && g.Home != nil {
		if mac := g.Router(); mac != "" {
			if seen || !g.Home.Known() {
				g.Home.Learn(mac)
			}
			if g.Home.Has(mac) {
				g.eng.Note(autopanic.HomeSeen)
			}
		}
	}
	if trusted {
		g.eng.Note(autopanic.TrustedSeen)
	}
	// An admin lifting our self-quarantine stops the wipe that follows it.
	g.mu.Lock()
	if st.CutOff == "quarantined" {
		g.sawQuarantined = true
	} else if g.sawQuarantined && st.CutOff == "" {
		g.sawQuarantined = false
		g.eng.Note(autopanic.Restored)
		g.logger.Info("autopanic: restored by an admin; no wipe")
	}
	g.mu.Unlock()

	for _, p := range g.eng.State().Pending {
		g.notify("Autopanic in "+time.Until(p.Deadline).Round(time.Second).String(), "Trigger: "+p.Trigger+" → "+string(p.Action)+". Unlock (or run ratlines-agent -autopanic-cancel) to stop it.")
	}
	for _, f := range g.eng.Check() {
		// Before the wipe that follows a self-quarantine: if we can see the
		// network and it no longer has us quarantined, an admin restored us.
		if f.Trigger == "wipe_after" && seen && st.CutOff == "" {
			g.eng.Note(autopanic.Restored)
			g.logger.Info("autopanic: restored by an admin; no wipe")
			continue
		}
		g.act(ctx, f)
	}
}

func (g *Guard) notify(title, text string) {
	if g.Notify != nil {
		g.Notify(title, text)
	}
}

func (g *Guard) act(ctx context.Context, f autopanic.Fire) {
	g.logger.Warn("AUTOPANIC", "trigger", f.Trigger, "action", f.Action)
	switch f.Action {
	case roles.ActionWarn:
		g.notify("Ratlines: "+f.Trigger, "Autopanic warning for this device.")
	case roles.ActionSelfQuarantine:
		g.notify("Ratlines: quarantined", "This device quarantined itself ("+f.Trigger+"). An admin can restore it.")
		if g.api.Safety != nil {
			cctx, cancel := context.WithTimeout(ctx, 15*time.Second)
			if err := g.api.Safety.QuarantineSelf(cctx, f.Trigger); err != nil {
				g.logger.Warn("autopanic: couldn't tell the network (it will see the device go silent)", "err", err)
			}
			cancel()
		}
	case roles.ActionWipe:
		g.notify("Ratlines: keys wiped", "Autopanic ("+f.Trigger+") destroyed this device's keys.")
		if g.Wipe != nil {
			g.Wipe()
		}
	case roles.ActionPanic:
		g.notify("Ratlines: panic", "Autopanic ("+f.Trigger+"): revoked everywhere, keys destroyed.")
		revoked := false
		if g.api.Safety != nil {
			cctx, cancel := context.WithTimeout(ctx, 15*time.Second)
			revoked = g.api.Safety.Panic(cctx) == nil
			cancel()
		}
		if revoked && g.api.AfterPanic != nil {
			g.api.AfterPanic()
		} else if g.Wipe != nil {
			g.Wipe()
		}
	}
}
