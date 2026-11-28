package p2p

import (
	"context"
	"testing"
	"time"

	"github.com/I232826/ratlines/pkg/roles"
)

// pair starts an owner gossip node and a desktop node that have
// converged, for tests that need real propagation.
func gossipPair(t *testing.T, ctx context.Context) (owner, pc *Gossip) {
	t.Helper()
	psk, _ := GeneratePSK()
	a := startNode(t, ctx, psk, nil)
	b := startNode(t, ctx, psk, a.Addrs())
	waitFor(t, "hosts to connect", func() bool { return len(a.Peers()) > 0 && len(b.Peers()) > 0 })

	o := newTestOwner(t)
	policy := roles.DefaultPolicy()
	ga, err := NewGossip(ctx, a, rec("boss", "keyBOSS", "10.44.0.9", "owner"), policy, o.gossipConfig(o.issueDevice(t, "boss", "keyBOSS", "owner")), quietLogger())
	if err != nil {
		t.Fatal(err)
	}
	gb, err := NewGossip(ctx, b, rec("pc", "keyPC", "10.44.0.2", "desktop"), policy, o.gossipConfig(o.issueDevice(t, "pc", "keyPC", "desktop")), quietLogger())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ga.Close(); gb.Close() })
	waitFor(t, "convergence", func() bool {
		na, _ := ga.Fetch(ctx)
		nb, _ := gb.Fetch(ctx)
		_, okA := devices(na)["pc"]
		_, okB := devices(nb)["boss"]
		return okA && okB
	})
	return ga, gb
}

// silent makes g believe it last heard device name `ago` before now,
// while having observed gossip steadily for `observing`.
func silent(g *Gossip, name, key string, roleNames []string, ago, observing time.Duration, now time.Time) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.records[name] = Record{Name: name, PublicKey: key, MeshIP: "10.44.0.50", Roles: roleNames}
	g.certRoles[name] = roleNames
	g.heard[name] = now.Add(-ago)
	g.observingSince = now.Add(-observing)
	g.lastHeardAny = now
}

func TestWatchdogQuarantinesSilentDevice(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	boss, _ := gossipPair(t, ctx)
	now := time.Now()

	// Server role: 15m grace. Silent 20m, observed for an hour.
	silent(boss, "srv", "keySRV", []string{"server"}, 20*time.Minute, time.Hour, now)
	if acted := boss.CheckDeadMansSwitch(now); len(acted) != 1 || !boss.IsQuarantined("keySRV") {
		t.Fatalf("acted on %v; srv should be quarantined", acted)
	}
	if boss.revoked.IsRevoked("keySRV") {
		t.Error("server role says quarantine, not revoke")
	}

	// Guest role: hard revoke.
	silent(boss, "visitor", "keyGUEST", []string{"guest"}, 25*time.Hour, 48*time.Hour, now)
	boss.CheckDeadMansSwitch(now)
	if !boss.revoked.IsRevoked("keyGUEST") {
		t.Error("guest should be hard-revoked")
	}

	// Restore, still silent: must not bounce straight back.
	if err := boss.Restore("keySRV"); err != nil {
		t.Fatal(err)
	}
	if boss.IsQuarantined("keySRV") {
		t.Fatal("still quarantined after restore")
	}
	if acted := boss.CheckDeadMansSwitch(time.Now()); len(acted) != 0 {
		t.Errorf("re-quarantined right after restore: %v", acted)
	}
}

func TestWatchdogGuardsAgainstItsOwnBlindSpots(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	boss, _ := gossipPair(t, ctx)
	now := time.Now()

	// Just woke up: we've only been listening for a minute, so a record
	// we last heard 20 minutes ago says nothing about the device.
	silent(boss, "srv", "keySRV", []string{"server"}, 20*time.Minute, time.Minute, now)
	if acted := boss.CheckDeadMansSwitch(now); len(acted) != 0 {
		t.Errorf("acted right after waking up: %v", acted)
	}

	// We ourselves haven't heard anyone for 10 minutes.
	silent(boss, "srv", "keySRV", []string{"server"}, 20*time.Minute, time.Hour, now)
	boss.mu.Lock()
	boss.lastHeardAny = now.Add(-10 * time.Minute)
	boss.mu.Unlock()
	if acted := boss.CheckDeadMansSwitch(now); len(acted) != 0 {
		t.Errorf("acted while cut off from gossip: %v", acted)
	}
}

func TestWatchdogNeedsRevokeRights(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	_, pc := gossipPair(t, ctx)
	now := time.Now()
	silent(pc, "srv", "keySRV", []string{"server"}, 20*time.Minute, time.Hour, now)
	if acted := pc.CheckDeadMansSwitch(now); len(acted) != 0 {
		t.Errorf("a desktop (no revoke rights) acted: %v", acted)
	}
	if err := pc.Quarantine("keyBOSS", "coup"); err == nil {
		t.Error("a desktop was able to quarantine")
	}
}

func TestQuarantineAndSelfRevocationSpreadFast(t *testing.T) {
	if testing.Short() {
		t.Skip("spins up real libp2p hosts")
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	boss, pc := gossipPair(t, ctx)

	// Converged nodes announce every 30s; the fast path must beat that.
	start := time.Now()
	if err := boss.Quarantine("keySOMEONE", "test"); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "quarantine to reach pc", func() bool { return pc.IsQuarantined("keySOMEONE") })
	if took := time.Since(start); took > 10*time.Second {
		t.Errorf("quarantine took %s to spread; the fast path should beat the 30s announce interval", took)
	}

	if err := pc.RevokeSelf("panic"); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "pc's self-revocation to reach boss", func() bool {
		n, _ := boss.Fetch(ctx)
		return n.IsRevoked("keyPC")
	})
}
