package p2p

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"testing"
	"time"

	"github.com/libp2p/go-libp2p/core/peer"

	"github.com/I232826/Ratlines/pkg/cert"
	"github.com/I232826/Ratlines/pkg/coord"
	"github.com/I232826/Ratlines/pkg/energy"
	"github.com/I232826/Ratlines/pkg/revocation"
	"github.com/I232826/Ratlines/pkg/roles"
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

// testOwner is a shared owner signing key for all test gossip nodes.
type testOwner struct {
	signer  *cert.SigningIdentity
	anchors cert.TrustAnchors
}

func newTestOwner(t *testing.T) testOwner {
	t.Helper()
	si, err := cert.NewSigningIdentity()
	if err != nil {
		t.Fatalf("NewSigningIdentity: %v", err)
	}
	ta, err := cert.NewTrustAnchors([]string{si.PublicKeyHex()})
	if err != nil {
		t.Fatalf("NewTrustAnchors: %v", err)
	}
	return testOwner{signer: si, anchors: ta}
}

// testDevice holds the cert material for one test node.
type testDevice struct {
	signer *cert.SigningIdentity
	cert   cert.Certificate
}

func (o testOwner) issueDevice(t *testing.T, name, wgKey, role string) testDevice {
	t.Helper()
	dev, err := cert.NewSigningIdentity()
	if err != nil {
		t.Fatalf("NewSigningIdentity: %v", err)
	}
	c, err := cert.SignCertificate(name, wgKey, dev.PublicKeyHex(), []string{role}, time.Time{}, o.signer)
	if err != nil {
		t.Fatalf("SignCertificate: %v", err)
	}
	return testDevice{signer: dev, cert: c}
}

func (o testOwner) gossipConfig(td testDevice) GossipConfig {
	return GossipConfig{
		DeviceCert: td.cert,
		Signer:     td.signer,
		Anchors:    o.anchors,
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

	waitFor(t, "hosts to connect", func() bool {
		return len(a.Peers()) > 0 && len(b.Peers()) > 0
	})

	owner := newTestOwner(t)
	devA := owner.issueDevice(t, "srv", "keySRV", "server")
	devB := owner.issueDevice(t, "pc", "keyPC", "desktop")

	policy := roles.DefaultPolicy()
	ga, err := NewGossip(ctx, a, rec("srv", "keySRV", "10.44.0.1", "server"), policy, owner.gossipConfig(devA), quietLogger())
	if err != nil {
		t.Fatalf("NewGossip(a): %v", err)
	}
	defer ga.Close()

	gb, err := NewGossip(ctx, b, rec("pc", "keyPC", "10.44.0.2", "desktop"), policy, owner.gossipConfig(devB), quietLogger())
	if err != nil {
		t.Fatalf("NewGossip(b): %v", err)
	}
	defer gb.Close()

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

	owner := newTestOwner(t)
	// Use "owner" role for srv so it has CapRevoke and can sign tombstones.
	devA := owner.issueDevice(t, "srv", "keySRV", "owner")
	devB := owner.issueDevice(t, "pc", "keyPC", "desktop")

	policy := roles.DefaultPolicy()
	ga, err := NewGossip(ctx, a, rec("srv", "keySRV", "10.44.0.1", "owner"), policy, owner.gossipConfig(devA), quietLogger())
	if err != nil {
		t.Fatalf("NewGossip(a): %v", err)
	}
	defer ga.Close()
	gb, err := NewGossip(ctx, b, rec("pc", "keyPC", "10.44.0.2", "desktop"), policy, owner.gossipConfig(devB), quietLogger())
	if err != nil {
		t.Fatalf("NewGossip(b): %v", err)
	}
	defer gb.Close()

	waitFor(t, "initial convergence", func() bool {
		n, _ := gb.Fetch(ctx)
		_, ok := devices(n)["srv"]
		return ok
	})

	if err := ga.Revoke("keyPHONE", "test revocation"); err != nil {
		t.Fatalf("Revoke: %v", err)
	}
	if err := ga.Publish(ctx); err != nil {
		t.Fatalf("Publish: %v", err)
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

	owner := newTestOwner(t)
	devA := owner.issueDevice(t, "srv", "keyREAL", "server")
	devB := owner.issueDevice(t, "pc", "keyPC", "desktop")

	policy := roles.DefaultPolicy()
	ga, err := NewGossip(ctx, a, rec("srv", "keyREAL", "10.44.0.1", "server"), policy, owner.gossipConfig(devA), quietLogger())
	if err != nil {
		t.Fatalf("NewGossip(a): %v", err)
	}
	defer ga.Close()

	gb, err := NewGossip(ctx, b, rec("pc", "keyPC", "10.44.0.2", "desktop"), policy, owner.gossipConfig(devB), quietLogger())
	if err != nil {
		t.Fatalf("NewGossip(b): %v", err)
	}
	defer gb.Close()

	waitFor(t, "a to learn about pc", func() bool {
		n, _ := ga.Fetch(ctx)
		_, ok := devices(n)["pc"]
		return ok
	})

	// b tries to publish a raw (unsigned) record claiming a's name.
	// With cert verification, this will be rejected.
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
		t.Errorf("a's own record was overwritten: key = %q", got)
	}

	// b should also reject the unsigned record now.
	nb, _ := gb.Fetch(ctx)
	if d, ok := devices(nb)["srv"]; ok && d.PublicKey == "keyFAKE" {
		t.Error("b accepted an unsigned forged record — cert verification should have rejected it")
	}
}

// TestGossipRejectsUnsignedRecords verifies that a raw (unsigned) record
// published to the topic is dropped by all peers.
func TestGossipRejectsUnsignedRecords(t *testing.T) {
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

	owner := newTestOwner(t)
	devA := owner.issueDevice(t, "srv", "keySRV", "server")
	devB := owner.issueDevice(t, "pc", "keyPC", "desktop")

	policy := roles.DefaultPolicy()
	ga, err := NewGossip(ctx, a, rec("srv", "keySRV", "10.44.0.1", "server"), policy, owner.gossipConfig(devA), quietLogger())
	if err != nil {
		t.Fatalf("NewGossip(a): %v", err)
	}
	defer ga.Close()
	gb, err := NewGossip(ctx, b, rec("pc", "keyPC", "10.44.0.2", "desktop"), policy, owner.gossipConfig(devB), quietLogger())
	if err != nil {
		t.Fatalf("NewGossip(b): %v", err)
	}
	defer gb.Close()

	// Wait for legitimate convergence first.
	waitFor(t, "b sees srv", func() bool {
		n, _ := gb.Fetch(ctx)
		_, ok := devices(n)["srv"]
		return ok
	})

	// Now b publishes a raw unsigned record for a new device "evil".
	raw, _ := json.Marshal(rec("evil", "keyEVIL", "10.44.0.9", "server"))
	if err := gb.publishRaw(ctx, raw); err != nil {
		t.Fatalf("publishRaw: %v", err)
	}
	time.Sleep(3 * time.Second)

	// a should not have accepted it.
	n, _ := ga.Fetch(ctx)
	if _, ok := devices(n)["evil"]; ok {
		t.Error("unsigned record was accepted — cert verification is broken")
	}
}

func TestGossipExpiresStaleRecords(t *testing.T) {
	owner := newTestOwner(t)
	devMe := owner.issueDevice(t, "me", "keyME", "server")

	g := &Gossip{
		self:       rec("me", "keyME", "10.44.0.1", "server"),
		ttl:        RecordTTL,
		policy:     roles.DefaultPolicy(),
		logger:     quietLogger(),
		deviceCert: devMe.cert,
		signer:     devMe.signer,
		anchors:    owner.anchors,
		records:    map[string]Record{},
		revoked:    revocation.NewStore(),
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

// TestGossipCarriesOffers checks a device's own offers, grants and upkeep
// reach others without a coordinator, and that a device can't offer what
// another forwards.
func TestGossipCarriesOffers(t *testing.T) {
	if testing.Short() {
		t.Skip("spins up real libp2p hosts")
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	psk, _ := GeneratePSK()
	a := startNode(t, ctx, psk, nil)
	b := startNode(t, ctx, psk, a.Addrs())
	waitFor(t, "hosts to connect", func() bool { return len(a.Peers()) > 0 && len(b.Peers()) > 0 })
	owner := newTestOwner(t)
	devA := owner.issueDevice(t, "srv", "keySRV", "server")
	devB := owner.issueDevice(t, "pc", "keyPC", "desktop")
	policy := roles.DefaultPolicy()
	ga, err := NewGossip(ctx, a, rec("srv", "keySRV", "10.44.0.1", "server"), policy, owner.gossipConfig(devA), quietLogger())
	if err != nil {
		t.Fatal(err)
	}
	defer ga.Close()
	gb, err := NewGossip(ctx, b, rec("pc", "keyPC", "10.44.0.2", "desktop"), policy, owner.gossipConfig(devB), quietLogger())
	if err != nil {
		t.Fatal(err)
	}
	defer gb.Close()

	offers := &coord.Offers{
		Netshares: []roles.Netshare{{Name: "nas", Kind: roles.SharePort, Target: "192.168.1.20", Ports: []string{"80/tcp"}}},
		Grants:    []roles.Grant{{ID: "g1", Share: "nas", To: []string{"device:pc"}}},
	}
	st := &energy.Statement{Month: "2026-11", Total: 10, Currency: "EUR", Parts: []energy.Part{{Owner: "login:x", Amount: 10}}}
	if err := ga.Announce(ctx, coord.Announcement{Offers: offers, Upkeep: st}); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "pc to see srv's offer and grant", func() bool {
		n, _ := gb.Fetch(ctx)
		return len(n.Policy.Netshares) == 1 && n.Policy.Netshares[0].Via == "srv" && len(n.Policy.Grants) == 1 && n.Policy.Grants[0].IssuedBy == "srv"
	})
	if up := gb.Upkeep()["srv"]; up.Total != 10 {
		t.Fatalf("srv's statement: %+v", up)
	}
	// A share claiming to go through another device isn't taken.
	forged := &coord.Offers{Netshares: []roles.Netshare{{Name: "other", Via: "pc", Kind: roles.SharePort, Target: "10.0.0.1", Ports: []string{"22/tcp"}}}}
	ga.Announce(ctx, coord.Announcement{Offers: forged})
	time.Sleep(2 * time.Second)
	n, _ := gb.Fetch(ctx)
	for _, s := range n.Policy.Netshares {
		if s.Via != "srv" {
			t.Fatalf("a share via another device: %+v", s)
		}
	}
}
