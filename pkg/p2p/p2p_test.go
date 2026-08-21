package p2p

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"testing"
	"time"

	"github.com/libp2p/go-libp2p/core/peer"

	"ratlines/pkg/coord"
	"ratlines/pkg/roles"
)

func quietLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}

func TestPSKRoundTrip(t *testing.T) {
	key, err := GeneratePSK()
	if err != nil {
		t.Fatalf("GeneratePSK: %v", err)
	}
	if _, err := ParsePSK(key); err != nil {
		t.Fatalf("ParsePSK on generated key: %v", err)
	}
}

func TestParsePSKRejectsBadInput(t *testing.T) {
	if _, err := ParsePSK("nothex!!"); err == nil {
		t.Error("expected error for non-hex key")
	}
	if _, err := ParsePSK("abcd"); err == nil {
		t.Error("expected error for too-short key")
	}
}

func TestLoadOrCreateHostKeyIsStable(t *testing.T) {
	dir := t.TempDir()

	first, err := LoadOrCreateHostKey(dir)
	if err != nil {
		t.Fatalf("LoadOrCreateHostKey: %v", err)
	}
	second, err := LoadOrCreateHostKey(dir)
	if err != nil {
		t.Fatalf("LoadOrCreateHostKey (reload): %v", err)
	}
	if !first.Equals(second) {
		t.Fatal("host key changed across reloads; peer ID would not be stable")
	}
}

// startNode brings up a libp2p host on loopback for testing.
func startNode(t *testing.T, ctx context.Context, psk string, bootstrap []string) *Node {
	t.Helper()
	n, err := NewNode(ctx, Config{
		StateDir:    t.TempDir(),
		NetworkKey:  psk,
		ListenAddrs: []string{"/ip4/127.0.0.1/tcp/0"},
		Bootstrap:   bootstrap,
	}, quietLogger())
	if err != nil {
		t.Fatalf("NewNode: %v", err)
	}
	t.Cleanup(func() { _ = n.Close() })
	return n
}

func rec(name, key, ip, role string) Record {
	return Record{
		Name: name, PublicKey: key, MeshIP: ip,
		Roles: []string{role}, AnnouncedAt: time.Now().UTC(),
	}
}

// waitFor polls until cond returns true or the deadline passes.
func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(30 * time.Second)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(200 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", what)
}

func devices(n coord.Network) map[string]coord.Device {
	out := make(map[string]coord.Device, len(n.Devices))
	for _, d := range n.Devices {
		out[d.Name] = d
	}
	return out
}

// TestGossipPropagatesBetweenNodes runs two real libp2p hosts and checks
// that a device announced on one is learned by the other with no
// central server involved.
func TestGossipPropagatesBetweenNodes(t *testing.T) {
	if testing.Short() {
		t.Skip("spins up real libp2p hosts")
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	psk, err := GeneratePSK()
	if err != nil {
		t.Fatalf("GeneratePSK: %v", err)
	}

	a := startNode(t, ctx, psk, nil)
	b := startNode(t, ctx, psk, a.Addrs())

	// Make sure the two are actually connected before gossiping.
	waitFor(t, "hosts to connect", func() bool {
		return len(a.Peers()) > 0 && len(b.Peers()) > 0
	})

	policy := roles.DefaultPolicy()
	ga, err := NewGossip(ctx, a, rec("srv", "keySRV", "10.44.0.1", "server"), policy, quietLogger())
	if err != nil {
		t.Fatalf("NewGossip(a): %v", err)
	}
	defer ga.Close()

	gb, err := NewGossip(ctx, b, rec("pc", "keyPC", "10.44.0.2", "desktop"), policy, quietLogger())
	if err != nil {
		t.Fatalf("NewGossip(b): %v", err)
	}
	defer gb.Close()

	// Each node should eventually learn about the other.
	waitFor(t, "b to learn about srv", func() bool {
		n, _ := gb.Fetch(ctx)
		_, ok := devices(n)["srv"]
		return ok
	})
	waitFor(t, "a to learn about pc", func() bool {
		n, _ := ga.Fetch(ctx)
		_, ok := devices(n)["pc"]
		return ok
	})

	n, _ := gb.Fetch(ctx)
	got := devices(n)
	if got["srv"].PublicKey != "keySRV" {
		t.Errorf("srv public key = %q, want keySRV", got["srv"].PublicKey)
	}
	if got["srv"].MeshIP != "10.44.0.1" {
		t.Errorf("srv mesh IP = %q, want 10.44.0.1", got["srv"].MeshIP)
	}
}

// TestGossipPropagatesRevocation checks a revocation published on one
// node reaches another and survives in its view.
func TestGossipPropagatesRevocation(t *testing.T) {
	if testing.Short() {
		t.Skip("spins up real libp2p hosts")
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	psk, _ := GeneratePSK()
	a := startNode(t, ctx, psk, nil)
	b := startNode(t, ctx, psk, a.Addrs())
	waitFor(t, "hosts to connect", func() bool {
		return len(a.Peers()) > 0 && len(b.Peers()) > 0
	})

	policy := roles.DefaultPolicy()
	ga, err := NewGossip(ctx, a, rec("srv", "keySRV", "10.44.0.1", "server"), policy, quietLogger())
	if err != nil {
		t.Fatalf("NewGossip(a): %v", err)
	}
	defer ga.Close()
	gb, err := NewGossip(ctx, b, rec("pc", "keyPC", "10.44.0.2", "desktop"), policy, quietLogger())
	if err != nil {
		t.Fatalf("NewGossip(b): %v", err)
	}
	defer gb.Close()

	waitFor(t, "initial convergence", func() bool {
		n, _ := gb.Fetch(ctx)
		_, ok := devices(n)["srv"]
		return ok
	})

	ga.Revoke("keyPHONE")
	if err := ga.Publish(ctx); err != nil {
		t.Fatalf("Announce: %v", err)
	}

	waitFor(t, "revocation to reach b", func() bool {
		n, _ := gb.Fetch(ctx)
		return n.IsRevoked("keyPHONE")
	})
}

// TestGossipIgnoresNameCollision checks a node will not let a peer
// overwrite its own record by claiming the same device name.
func TestGossipIgnoresNameCollision(t *testing.T) {
	if testing.Short() {
		t.Skip("spins up real libp2p hosts")
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	psk, _ := GeneratePSK()
	a := startNode(t, ctx, psk, nil)
	b := startNode(t, ctx, psk, a.Addrs())
	waitFor(t, "hosts to connect", func() bool {
		return len(a.Peers()) > 0 && len(b.Peers()) > 0
	})

	policy := roles.DefaultPolicy()
	ga, err := NewGossip(ctx, a, rec("srv", "keyREAL", "10.44.0.1", "server"), policy, quietLogger())
	if err != nil {
		t.Fatalf("NewGossip(a): %v", err)
	}
	defer ga.Close()

	gb, err := NewGossip(ctx, b, rec("pc", "keyPC", "10.44.0.2", "desktop"), policy, quietLogger())
	if err != nil {
		t.Fatalf("NewGossip(b): %v", err)
	}
	defer gb.Close()

	// Confirm delivery works at all, so a later "nothing changed" result
	// means the record was rejected rather than never received.
	waitFor(t, "a to learn about pc", func() bool {
		n, _ := ga.Fetch(ctx)
		_, ok := devices(n)["pc"]
		return ok
	})

	// Now b forges a record claiming a's device name with a different key.
	forged, err := json.Marshal(rec("srv", "keyFAKE", "10.44.0.9", "server"))
	if err != nil {
		t.Fatalf("marshal forged record: %v", err)
	}
	if err := gb.publishRaw(ctx, forged); err != nil {
		t.Fatalf("publishRaw: %v", err)
	}
	time.Sleep(3 * time.Second)

	n, _ := ga.Fetch(ctx)
	if got := devices(n)["srv"].PublicKey; got != "keyREAL" {
		t.Errorf("a's own record was overwritten by a peer claiming its name: key = %q", got)
	}

	// b, which has no record of its own under that name, does accept it —
	// nothing yet binds a device name to a host key. That binding is what
	// enrollment certificates will provide; see the Record doc comment.
	nb, _ := gb.Fetch(ctx)
	if _, ok := devices(nb)["srv"]; !ok {
		t.Log("note: peer did not accept the forged record")
	}
}

func TestGossipExpiresStaleRecords(t *testing.T) {
	g := &Gossip{
		self:    rec("me", "keyME", "10.44.0.1", "server"),
		ttl:     RecordTTL,
		policy:  roles.DefaultPolicy(),
		logger:  quietLogger(),
		records: map[string]Record{},
		revoked: map[string]bool{},
	}
	g.records["me"] = g.self

	fresh := rec("fresh", "keyFRESH", "10.44.0.2", "desktop")
	stale := rec("stale", "keySTALE", "10.44.0.3", "desktop")
	stale.AnnouncedAt = time.Now().Add(-2 * RecordTTL)
	g.records["fresh"] = fresh
	g.records["stale"] = stale

	n, err := g.Fetch(context.Background())
	if err != nil {
		t.Fatalf("Fetch: %v", err)
	}
	got := devices(n)
	if _, ok := got["stale"]; ok {
		t.Error("record past its TTL should have been dropped")
	}
	if _, ok := got["fresh"]; !ok {
		t.Error("fresh record should be present")
	}
	if _, ok := got["me"]; !ok {
		t.Error("our own record should never expire")
	}
}

func TestNodeAddrsIncludePeerID(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	psk, _ := GeneratePSK()
	n := startNode(t, ctx, psk, nil)

	addrs := n.Addrs()
	if len(addrs) == 0 {
		t.Fatal("expected at least one listen address")
	}
	for _, a := range addrs {
		if _, err := peer.AddrInfoFromString(a); err != nil {
			t.Errorf("address %q is not a usable bootstrap address: %v", a, err)
		}
	}
}
