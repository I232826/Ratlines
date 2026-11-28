package p2p

import (
	"context"
	"fmt"
	"time"

	"github.com/I232826/Ratlines/pkg/revocation"
	"github.com/I232826/Ratlines/pkg/roles"
)

// Dead-man's switch in decentralized mode.
//
// There is no central clock, so every node holding revoke or admin
// rights watches: when it has heard nothing from a device for longer
// than that device's certified roles allow, it signs a quarantine (or a
// revocation, per timeout_action) and gossips it. Several watchers may
// do this for the same device; the tombstones agree, so it doesn't
// matter.
//
// Two guards keep a watcher from acting on its own blind spots:
//   - silence is measured by when *we* last received the device's
//     record, not by the timestamp the device put in it;
//   - a watcher only judges after it has itself been hearing gossip
//     without a gap for longer than the grace in question.

// DefaultWatchdogInterval is how often a watcher checks for silence.
const DefaultWatchdogInterval = 15 * time.Second

// RunWatchdog runs the dead-man's switch until ctx is cancelled. It does
// nothing on devices without revoke or admin rights.
func (g *Gossip) RunWatchdog(ctx context.Context, interval time.Duration) {
	if !g.canRevoke() {
		return
	}
	if interval <= 0 {
		interval = DefaultWatchdogInterval
	}
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case now := <-t.C:
			g.CheckDeadMansSwitch(now)
		}
	}
}

// CheckDeadMansSwitch acts on every device silent past its grace at
// time now, and returns the names it acted on.
func (g *Gossip) CheckDeadMansSwitch(now time.Time) []string {
	type act struct {
		name, key string
		kind      revocation.Kind
		reason    string
	}
	var todo []act

	g.mu.RLock()
	observing := now.Sub(g.observingSince)
	if !g.lastHeardAny.IsZero() && now.Sub(g.lastHeardAny) > 2*g.interval {
		observing = 0 // we're the ones who've gone quiet
	}
	for name, rec := range g.records {
		if name == g.self.Name || g.IsCutOff(rec.PublicKey) {
			continue
		}
		grace, action := g.policy.Resolve(g.certRoles[name]).DeadMansSwitch()
		if grace == 0 || observing <= grace {
			continue
		}
		last := g.heard[name]
		if r := g.revoked.LastRestore(rec.PublicKey); r.After(last) {
			last = r
		}
		if last.IsZero() || now.Sub(last) <= grace {
			continue
		}
		kind := revocation.KindQuarantine
		if action == roles.ActionHardRevoke {
			kind = revocation.KindRevoke
		}
		todo = append(todo, act{name, rec.PublicKey, kind,
			fmt.Sprintf("dead-man's switch: no check-in for %s (grace %s)", now.Sub(last).Round(time.Second), grace)})
	}
	g.mu.RUnlock()

	var acted []string
	for _, a := range todo {
		if err := g.issue(a.kind, a.key, a.reason); err != nil {
			g.logger.Warn("dead-man's switch: could not issue", "device", a.name, "err", err)
			continue
		}
		g.logger.Warn("dead-man's switch", "device", a.name, "action", kindName(a.kind), "reason", a.reason)
		acted = append(acted, a.name)
	}
	return acted
}
