package p2p

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"sync"
	"time"

	pubsub "github.com/libp2p/go-libp2p-pubsub"
	"github.com/libp2p/go-libp2p/core/peer"
	ma "github.com/multiformats/go-multiaddr"
	manet "github.com/multiformats/go-multiaddr/net"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"

	"github.com/I232826/Ratlines/pkg/cert"
	"github.com/I232826/Ratlines/pkg/chat"
	"github.com/I232826/Ratlines/pkg/coord"
	"github.com/I232826/Ratlines/pkg/energy"
	"github.com/I232826/Ratlines/pkg/revocation"
	"github.com/I232826/Ratlines/pkg/roles"
)

// deviceTopic is the pubsub topic device announcements travel on.
const deviceTopic = "ratlines/devices/v1"

// republishInterval is how often a node re-announces itself. Records
// expire, so a node that goes away stops appearing once its last record
// ages out.
const republishInterval = 30 * time.Second

// RecordTTL is how long a device record is trusted after it was
// published. Must be comfortably larger than republishInterval so a
// single missed announcement does not drop a live peer.
const RecordTTL = 3 * republishInterval

// Record is one device announcing itself to the network.
//
// It carries only public information — WireGuard public key, mesh
// address, endpoint, roles. Private keys never leave the device.
//
// Authenticity is two-layered: the record is wrapped in a SignedRecord
// carrying the device's certificate (signed by an owner) and a
// signature over the record bytes (signed by the device's own Ed25519
// key bound in the certificate). This proves both that an owner
// authorized the device AND that the record was published by that
// specific device — not replayed by someone else.
type Record struct {
	Name       string                 `json:"name"`
	PublicKey  string                 `json:"public_key"`
	MeshIP     string                 `json:"mesh_ip"`
	Endpoint   string                 `json:"endpoint,omitempty"`
	Roles      []string               `json:"roles"`
	Tombstones []revocation.Tombstone `json:"tombstones,omitempty"`
	// Successions: owner keys retired after a lost device (passed on).
	Successions []cert.Succession `json:"successions,omitempty"`
	AnnouncedAt time.Time         `json:"announced_at"`
	// Rolls and OwnerCuts: who co-owns machines, and machines' identities
	// their co-owners cut off (revocation/owners.go).
	Rolls     []revocation.Roll     `json:"rolls,omitempty"`
	OwnerCuts []revocation.OwnerCut `json:"owner_cuts,omitempty"`
	// P2PAddrs are this device's libp2p addresses (with /p2p/ID). Other
	// nodes remember them and dial them directly, so the network stays
	// connected when the bootstrap node goes away.
	P2PAddrs []string `json:"p2p_addrs,omitempty"`
	// MeetingPoint: others find the network through this device.
	MeetingPoint bool `json:"meeting_point,omitempty"`
	// Quiet: its owner doesn't show others whether it's on.
	Quiet bool `json:"quiet,omitempty"`
	// ListenPort is the device's WireGuard port and LocalEndpoints its
	// LAN addresses. Without -advertise, peers combine the port with the
	// IP they see this device's libp2p connection come from (its NAT's
	// public IP) to form the endpoint they dial.
	ListenPort     int      `json:"listen_port,omitempty"`
	LocalEndpoints []string `json:"local_endpoints,omitempty"`
	// Relay marks an always-on node (a DHT server) that forwards
	// WireGuard packets between members that can't connect directly.
	Relay bool `json:"relay,omitempty"`
	// BTAddr is the device's Bluetooth address, learned over the mesh so
	// that nearby devices can reach it over Bluetooth when IP fails.
	BTAddr string `json:"bt_addr,omitempty"`
	// Offers are this device's own offers and grants (roles/grant.go),
	// Upkeep its current statement, OnionKey its onion relay key: what a
	// coordinator would otherwise collect from announcements.
	Offers   *coord.Offers     `json:"offers,omitempty"`
	Upkeep   *energy.Statement `json:"upkeep,omitempty"`
	OnionKey string            `json:"onion_key,omitempty"`
}

// Device converts a record into coordination state.
func (r Record) Device() coord.Device {
	return coord.Device{
		Name:      r.Name,
		PublicKey: r.PublicKey,
		MeshIP:    r.MeshIP,
		Endpoint:  r.Endpoint,
		Roles:     r.Roles,

		LocalEndpoints: r.LocalEndpoints,
		MeetingPoint:   r.MeetingPoint,
		Quiet:          r.Quiet,
	}
}

// Gossip is a coord.Source backed by pubsub rather than a central
// server. Each node announces itself periodically and collects the
// announcements of others into a view of the network.
//
// The role policy is *not* gossiped. It is configured locally on every
// node, so a node cannot be talked into a looser policy by anything it
// receives over the network — the policy is the thing deciding who may
// reach whom, and accepting it from peers would undo that.
type Gossip struct {
	self     Record
	policy   roles.Policy
	logger   *slog.Logger
	interval time.Duration
	ttl      time.Duration

	// Certificate auth: the device's own cert and signing key, plus the
	// set of owner signing keys trusted to issue certificates.
	deviceCert cert.Certificate
	signer     *cert.SigningIdentity
	anchors    cert.TrustAnchors

	topic  *pubsub.Topic
	sub    *pubsub.Subscription
	hostID peer.ID
	node   *Node

	mu      sync.RWMutex
	records map[string]Record // by device name
	// signed holds each record as it was signed, so it can be passed on
	// (over Bluetooth, or from Bluetooth onto pubsub) with its signature.
	signed map[string][]byte
	// heard is when we last received a valid record from each device,
	// by our own clock (record timestamps are the sender's claim).
	heard map[string]time.Time
	// certRoles are each device's certified roles — what the dead-man's
	// switch goes by, not the roles a record merely claims.
	certRoles map[string][]string
	// certOwners are each device's owner, from its certificate.
	certOwners map[string]cert.Owner
	// certs are each device's whole certificate (the proof an owner's
	// device attaches when it cuts off another of theirs).
	certs map[string]cert.Certificate
	// certMobile: devices whose certificate marks them mobile.
	certMobile map[string]bool
	// signerOwners: a device's signing key → its owner (owners revoke
	// their own devices).
	signerOwners map[string]string
	// observingSince is when our current unbroken run of hearing gossip
	// began. The watchdog only judges others' silence after observing for
	// longer than the grace itself (a laptop waking after two days must
	// not quarantine everyone whose old record it still holds).
	observingSince time.Time
	lastHeardAny   time.Time
	pushNow        chan struct{}

	stateFile string
	dirty     bool

	relayOnce sync.Once
	wgRelay   *wgRelay
	revoked   *revocation.Store
	owners    *revocation.OwnerStore
	ownersMu  sync.Mutex
	keyCerts  sync.Map // WireGuard key → its certificate (cert.Certificate)
	revokers  []string // signing keys of peers whose certs grant CapRevoke
}

// GossipConfig holds the certificate material for a gossip participant.
type GossipConfig struct {
	// DeviceCert is this device's certificate, signed by an owner.
	DeviceCert cert.Certificate
	// Signer is this device's Ed25519 signing key (matches the
	// signing_key field in DeviceCert).
	Signer *cert.SigningIdentity
	// Anchors are the owner signing keys trusted to issue certificates.
	Anchors cert.TrustAnchors
	// StateFile, if set, keeps the signed records across restarts, so a
	// device that starts while offline still knows its peers (their
	// Bluetooth addresses above all). Records are public; it's plain JSON.
	StateFile string
}

// NewGossip joins the device topic and starts collecting announcements.
// self describes this device; policy is the locally configured role set.
// gc carries the certificate material for signing and verifying records.
func NewGossip(ctx context.Context, n *Node, self Record, policy roles.Policy, gc GossipConfig, logger *slog.Logger) (*Gossip, error) {
	if logger == nil {
		logger = slog.Default()
	}
	if self.Name == "" || self.PublicKey == "" {
		return nil, fmt.Errorf("p2p: gossip needs this device's name and public key")
	}

	ps, err := pubsub.NewGossipSub(ctx, n.Host())
	if err != nil {
		return nil, fmt.Errorf("p2p: start pubsub: %w", err)
	}
	topic, err := ps.Join(deviceTopic)
	if err != nil {
		return nil, fmt.Errorf("p2p: join topic: %w", err)
	}
	sub, err := topic.Subscribe()
	if err != nil {
		return nil, fmt.Errorf("p2p: subscribe: %w", err)
	}

	g := &Gossip{
		self:           self,
		policy:         policy,
		logger:         logger,
		interval:       republishInterval,
		ttl:            RecordTTL,
		deviceCert:     gc.DeviceCert,
		signer:         gc.Signer,
		anchors:        gc.Anchors,
		topic:          topic,
		sub:            sub,
		hostID:         n.ID(),
		node:           n,
		records:        make(map[string]Record),
		signed:         make(map[string][]byte),
		revoked:        revocation.NewStore(),
		owners:         &revocation.OwnerStore{Anchors: gc.Anchors},
		heard:          make(map[string]time.Time),
		certRoles:      make(map[string][]string),
		certOwners:     make(map[string]cert.Owner),
		certs:          make(map[string]cert.Certificate),
		certMobile:     make(map[string]bool),
		signerOwners:   make(map[string]string),
		pushNow:        make(chan struct{}, 1),
		observingSince: time.Now(),
	}
	// If this device's roles grant CapRevoke or CapAdmin, register its
	// signing key as an authorized revoker.
	selfGrants := policy.Resolve(gc.DeviceCert.Roles)
	if selfGrants.Has(roles.CapRevoke) || selfGrants.Has(roles.CapAdmin) {
		g.revokers = append(g.revokers, gc.Signer.PublicKeyHex())
	}
	g.records[self.Name] = self
	g.keyCerts.Store(gc.DeviceCert.PublicKey, gc.DeviceCert)
	if gc.StateFile != "" {
		g.stateFile = gc.StateFile
		g.loadOwners()
		g.loadRecords()
		go g.saveLoop(ctx)
	}

	go g.readLoop(ctx)
	go g.announceLoop(ctx)
	go g.healLoop(ctx)

	return g, nil
}

// healLoop connects anew when nothing is heard over the connections there
// are, or there are none. A connection can come up without gossip over it:
// when this device was connected as the same peer a moment before (it just
// joined, or restarted), the other side may still be closing that one.
func (g *Gossip) healLoop(ctx context.Context) {
	quiet := max(4*g.interval, 30*time.Second)
	// The last try, and how long until the next: soon, while nobody was
	// heard yet.
	since, wait := time.Now(), 30*time.Second
	t := time.NewTicker(5 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		heard := g.LastHeard()
		if heard.After(since) {
			wait = quiet
		} else {
			heard = since
		}
		if time.Since(heard) < wait || (len(g.node.host.Network().Peers()) == 0 && len(g.node.bootstrap) == 0) {
			continue
		}
		g.logger.Info("nothing heard from the network: connecting anew", "connections", len(g.node.host.Network().Peers()))
		g.node.reconnectAll(ctx)
		since, wait = time.Now(), min(2*wait, 10*time.Minute) // longer each time
	}
}

// readLoop consumes announcements until ctx is cancelled.
func (g *Gossip) readLoop(ctx context.Context) {
	for {
		msg, err := g.sub.Next(ctx)
		if err != nil {
			return // context cancelled or subscription closed
		}
		if msg.ReceivedFrom == g.hostID {
			continue
		}

		g.ingest(msg.Data, msg.ReceivedFrom.String(), false)
	}
}

// ingest verifies a signed record and takes it in if it's newer than
// what we hold. from names where it came from, for logs. relayed means
// it was passed on store-and-forward (over Bluetooth) rather than heard
// live, so its age is the record's own timestamp, not "now". It reports
// whether the record was new to us.
func (g *Gossip) ingest(data []byte, from string, relayed bool) bool {
	var sr cert.SignedRecord
	if err := json.Unmarshal(data, &sr); err != nil {
		g.logger.Warn("ignoring malformed signed record", "from", from, "err", err)
		return false
	}
	// Successions prove themselves; take them in before checking the
	// record (whose certificate one may retire).
	var peek struct {
		Successions []cert.Succession `json:"successions"`
	}
	if json.Unmarshal(sr.Record, &peek) == nil && len(peek.Successions) > 0 && len(peek.Successions) <= 64 {
		g.takeSuccessions(peek.Successions)
	}
	if err := sr.VerifyRecord(g.anchors); err != nil {
		g.logger.Warn("ignoring record with invalid certificate/signature", "from", from, "err", err)
		return false
	}
	var rec Record
	if err := json.Unmarshal(sr.Record, &rec); err != nil {
		g.logger.Warn("ignoring malformed inner record", "from", from, "err", err)
		return false
	}
	if err := rec.Device().Validate(); err != nil {
		g.logger.Warn("ignoring invalid device record", "from", from, "err", err)
		return false
	}
	// The cert binds a name and WireGuard key — reject records that
	// don't match, even if the signatures are valid.
	if rec.Name != sr.Cert.Name {
		g.logger.Warn("record name does not match certificate", "record", rec.Name, "cert", sr.Cert.Name)
		return false
	}
	if rec.PublicKey != sr.Cert.PublicKey {
		g.logger.Warn("record key does not match certificate", "record", rec.PublicKey, "cert", sr.Cert.PublicKey)
		return false
	}
	if rec.Name == g.self.Name {
		if !relayed {
			g.logger.Warn("ignoring record claiming our own device name", "name", rec.Name, "from", from)
		}
		return false
	}

	// What's said about co-owned machines proves itself, however old the
	// record is.
	if len(rec.Rolls) <= 64 && len(rec.OwnerCuts) <= 64 {
		fresh := false
		for _, r := range rec.Rolls {
			fresh = g.owners.AddRoll(r) || fresh
		}
		for _, c := range rec.OwnerCuts {
			if g.owners.AddCut(c) {
				fresh = true
				g.logger.Warn("a machine's co-owners cut it off or back in", "machine", c.Name, "reason", c.Reason)
			}
		}
		if fresh {
			g.saveOwners()
			g.publishSoon()
		}
	}
	g.keyCerts.Store(rec.PublicKey, sr.Cert)

	now := time.Now()
	g.mu.Lock()
	// Only ever move forward: a record passed on late (or replayed) must
	// not replace a newer one. A held record dated in the future (a
	// device whose clock was wrong) doesn't block corrections.
	if old, ok := g.records[rec.Name]; ok && !rec.AnnouncedAt.After(old.AnnouncedAt) && !old.AnnouncedAt.After(now.Add(maxClockSkew)) {
		g.mu.Unlock()
		return false
	}
	g.records[rec.Name] = rec
	g.signed[rec.Name] = append([]byte(nil), data...)
	g.dirty = true
	if !g.lastHeardAny.IsZero() && now.Sub(g.lastHeardAny) > 2*g.interval {
		g.observingSince = now // we were cut off from gossip; start over
	}
	g.lastHeardAny = now
	heard := now
	if relayed && rec.AnnouncedAt.Before(now) {
		// Passed on by others: the device was alive when it signed this,
		// not necessarily now.
		heard = rec.AnnouncedAt
	}
	if heard.After(g.heard[rec.Name]) {
		g.heard[rec.Name] = heard
	}
	g.certRoles[rec.Name] = sr.Cert.Roles
	g.certOwners[rec.Name] = cert.Owner{ID: sr.Cert.Owner, Name: sr.Cert.OwnerName}
	g.certMobile[rec.Name] = sr.Cert.Mobile
	g.certs[rec.Name] = sr.Cert
	if sr.Cert.Owner != "" {
		g.signerOwners[sr.Cert.SigningKey] = sr.Cert.Owner
	}

	// If this peer's cert grants revoke capability, trust its signing
	// key for tombstone verification.
	peerGrants := g.policy.Resolve(sr.Cert.Roles)
	if peerGrants.Has(roles.CapRevoke) || peerGrants.Has(roles.CapAdmin) {
		g.addRevoker(sr.Cert.SigningKey)
	}

	learned := false
	for _, ts := range rec.Tombstones {
		revokers := g.revokers
		if ts.Kind != revocation.KindRestore && g.ownsKeyLocked(g.signerOwners[ts.Issuer], ts.RevokedKey) {
			revokers = append(slices.Clone(revokers), ts.Issuer) // the owner, about their own device
		}
		if err := ts.Verify(g.anchors, revokers); err != nil {
			g.logger.Warn("ignoring unverified tombstone", "key", ts.RevokedKey, "err", err)
			continue
		}
		if g.revoked.Add(ts) {
			learned = true
			g.logger.Warn("learned of a cut-off device", "key", ts.RevokedKey, "kind", kindName(ts.Kind), "reason", ts.Reason)
		}
	}
	g.mu.Unlock()

	// Fast path: pass a new revocation/quarantine on right away rather
	// than at our next scheduled announcement.
	if learned {
		g.publishSoon()
	}
	// The record is verified; remember where this device can be dialed
	// so we can reach it without going through anyone else.
	g.node.Remember(rec.P2PAddrs)
	return true
}

// loadRecords takes in the records saved by a previous run (checked like
// any relayed record).
func (g *Gossip) loadRecords() {
	raw, err := os.ReadFile(g.stateFile)
	if err != nil {
		return
	}
	var saved []json.RawMessage
	if json.Unmarshal(raw, &saved) != nil {
		return
	}
	n := 0
	for _, r := range saved {
		if g.ingest(r, "saved", true) {
			n++
		}
	}
	g.logger.Info("remembered devices from the last run", "records", n)
}

// saveLoop writes the records out when they changed, at most every 30 s.
func (g *Gossip) saveLoop(ctx context.Context) {
	t := time.NewTicker(30 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			g.saveRecords()
			return
		case <-t.C:
			g.saveRecords()
		}
	}
}

func (g *Gossip) saveRecords() {
	g.mu.Lock()
	if !g.dirty {
		g.mu.Unlock()
		return
	}
	g.dirty = false
	var out []json.RawMessage
	for name, raw := range g.signed {
		if name != g.self.Name {
			out = append(out, raw)
		}
	}
	g.mu.Unlock()
	b, _ := json.Marshal(out)
	tmp := g.stateFile + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err == nil {
		_ = os.Rename(tmp, g.stateFile)
	}
}

// maxClockSkew is how far in the future a record's timestamp may be
// before it stops counting as "newer" than corrections.
const maxClockSkew = 10 * time.Minute

// Digest maps each device we hold a signed record for to that record's
// timestamp (Unix ms): what we have, for a peer to compare against.
func (g *Gossip) Digest() map[string]int64 {
	g.mu.RLock()
	defer g.mu.RUnlock()
	out := make(map[string]int64, len(g.signed))
	for name := range g.signed {
		out[name] = g.records[name].AnnouncedAt.UnixMilli()
	}
	return out
}

// NewerThan returns the signed records we hold that are newer than (or
// missing from) a peer's digest.
func (g *Gossip) NewerThan(theirs map[string]int64) [][]byte {
	g.mu.RLock()
	defer g.mu.RUnlock()
	var out [][]byte
	for name, raw := range g.signed {
		if at, ok := theirs[name]; !ok || g.records[name].AnnouncedAt.UnixMilli() > at {
			out = append(out, raw)
		}
	}
	return out
}

// Forward puts a record that arrived off-pubsub (over Bluetooth) onto
// pubsub, so the rest of the network hears from a device that only this
// node can currently reach.
func (g *Gossip) Forward(ctx context.Context, raw []byte) error {
	return g.topic.Publish(ctx, raw)
}

// SetBTAddr sets the Bluetooth address this device advertises.
func (g *Gossip) SetBTAddr(addr string) {
	g.mu.Lock()
	g.self.BTAddr = addr
	g.mu.Unlock()
	g.publishSoon()
}

// BTPeers lists the devices with a Bluetooth address, other than this
// one and those cut off: name, address and libp2p peer ID.
func (g *Gossip) BTPeers() []BTPeer {
	g.mu.RLock()
	defer g.mu.RUnlock()
	var out []BTPeer
	for name, rec := range g.records {
		if name == g.self.Name || rec.BTAddr == "" || g.revoked.IsRevoked(rec.PublicKey) {
			continue
		}
		if _, q := g.revoked.Quarantined(rec.PublicKey); q {
			continue
		}
		id, ok := peerIDOf(rec)
		if !ok {
			continue
		}
		out = append(out, BTPeer{Name: name, Addr: rec.BTAddr, ID: id})
	}
	return out
}

// BTPeer is a device reachable, perhaps, over Bluetooth.
type BTPeer struct {
	Name string
	Addr string
	ID   peer.ID
}

// announceLoop republishes this device's record, starting fast and
// backing off to the steady-state interval.
//
// The rapid start matters: gossipsub needs a moment to form its mesh
// with new peers, so the very first announcement is often published
// into the void. Retrying quickly means a joining node converges in
// seconds rather than waiting a full interval to be noticed.
func (g *Gossip) announceLoop(ctx context.Context) {
	delay := time.Second
	for {
		if err := g.Publish(ctx); err != nil && ctx.Err() == nil {
			g.logger.Warn("announce failed", "err", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(delay):
		case <-g.pushNow:
		}
		if delay < g.interval {
			if delay *= 2; delay > g.interval {
				delay = g.interval
			}
		}
	}
}

// publishRaw publishes arbitrary bytes to the device topic. Used by
// tests to simulate a misbehaving peer.
func (g *Gossip) publishRaw(ctx context.Context, body []byte) error {
	return g.topic.Publish(ctx, body)
}

// Publish sends this device's current record to the network, wrapped
// in a SignedRecord with the device's certificate and signature.
func (g *Gossip) Publish(ctx context.Context) error {
	g.mu.Lock()
	g.self.AnnouncedAt = time.Now().UTC()
	g.self.Tombstones = g.revoked.All()
	g.self.Successions = cert.Successions()
	me := g.deviceCert.Owner
	g.self.Rolls, g.self.OwnerCuts = g.owners.All(func(r revocation.Roll) bool { return r.Owner == me || slices.Contains(r.Members, me) })
	g.self.P2PAddrs = g.node.Addrs()
	rec := g.self
	g.records[rec.Name] = rec
	g.mu.Unlock()

	recBytes, err := json.Marshal(rec)
	if err != nil {
		return err
	}

	sr, err := cert.SignRecord(recBytes, g.deviceCert, g.signer)
	if err != nil {
		return fmt.Errorf("p2p: sign record: %w", err)
	}

	body, err := json.Marshal(sr)
	if err != nil {
		return err
	}
	g.mu.Lock()
	g.signed[rec.Name] = body
	g.mu.Unlock()
	return g.topic.Publish(ctx, body)
}

// Upkeep is every device's current upkeep statement, by device name.
func (g *Gossip) Upkeep() map[string]energy.Statement {
	g.mu.RLock()
	defer g.mu.RUnlock()
	out := map[string]energy.Statement{}
	cutoff := time.Now().Add(-g.ttl)
	for _, rec := range g.records {
		if rec.Upkeep != nil && (rec.Name == g.self.Name || !rec.AnnouncedAt.Before(cutoff)) {
			out[rec.Name] = *rec.Upkeep
		}
	}
	return out
}

// SetQuiet says whether others are shown that this device is on.
func (g *Gossip) SetQuiet(on bool) {
	g.mu.Lock()
	same := g.self.Quiet == on
	g.self.Quiet = on
	g.mu.Unlock()
	if !same {
		g.publishSoon()
	}
}

// SetEndpoint updates the endpoint this device advertises.
func (g *Gossip) SetEndpoint(endpoint string) {
	g.mu.Lock()
	g.self.Endpoint = endpoint
	g.mu.Unlock()
}

// Announce implements the node.Announcer interface: it records the
// endpoint the node wants to advertise and pushes an updated record out
// immediately, rather than waiting for the next periodic publish.
func (g *Gossip) Announce(ctx context.Context, a coord.Announcement) error {
	g.mu.Lock()
	if a.Endpoint != "" {
		g.self.Endpoint = a.Endpoint
	}
	g.self.ListenPort = a.ListenPort
	if len(a.LocalEndpoints) > 8 {
		a.LocalEndpoints = a.LocalEndpoints[:8]
	}
	g.self.LocalEndpoints = a.LocalEndpoints
	// What a coordinator would collect: this device's own offers and
	// grants, its upkeep statement, its onion key.
	if a.Offers != nil {
		g.self.Offers = a.Offers
	}
	g.self.Upkeep, g.self.OnionKey = a.Upkeep, a.OnionKey
	g.mu.Unlock()
	return g.Publish(ctx)
}

// Revoke creates a signed tombstone marking a WireGuard public key
// untrusted, and spreads it on the next announcement. Revocations are
// sticky: once a node has verified one it keeps republishing it, so
// the tombstone survives the revoking node going offline.
func (g *Gossip) Revoke(publicKey, reason string) error {
	ts, err := revocation.SignTombstone(publicKey, reason, g.signer)
	if err != nil {
		return err
	}
	g.revoked.Add(ts)
	g.publishSoon()
	return nil
}

// RevokeChecked is Revoke for user-facing callers: it refuses unless
// this device's roles grant revoke or admin (peers would reject the
// tombstone anyway; this says so up front).
func (g *Gossip) RevokeChecked(publicKey, reason string) error {
	g.mu.RLock()
	mine := g.ownsKeyLocked(g.deviceCert.Owner, publicKey)
	g.mu.RUnlock()
	if !mine && !g.canRevoke() {
		return fmt.Errorf("p2p: this device's roles don't grant revoke or admin")
	}
	if !g.canRevoke() {
		return g.cutOffOwn(revocation.KindRevoke, publicKey, reason)
	}
	return g.Revoke(publicKey, reason)
}

// cutOffOwn revokes or quarantines another of this owner's devices
// without revoke rights: the tombstone carries both certificates, so
// every node can check it's the owner's own (see revocation.SignOwn).
func (g *Gossip) cutOffOwn(kind revocation.Kind, publicKey, reason string) error {
	g.mu.RLock()
	var target *cert.Certificate
	for name, rec := range g.records {
		if rec.PublicKey == publicKey {
			if c, ok := g.certs[name]; ok {
				target = &c
			}
		}
	}
	by := g.deviceCert
	g.mu.RUnlock()
	if target == nil {
		return fmt.Errorf("p2p: that device's certificate isn't known here")
	}
	ts, err := revocation.SignOwn(kind, by, *target, reason, g.signer, g.revoked.NextStamp(publicKey))
	if err != nil {
		return err
	}
	g.revoked.Add(ts)
	g.publishSoon()
	return nil
}

// publishSoon wakes the announce loop to republish immediately.
func (g *Gossip) publishSoon() {
	select {
	case g.pushNow <- struct{}{}:
	default:
	}
}

// Quarantine cuts a device off until a restore (needs revoke rights).
func (g *Gossip) Quarantine(publicKey, reason string) error {
	return g.issue(revocation.KindQuarantine, publicKey, reason)
}

// Restore lifts a quarantine (needs revoke rights).
func (g *Gossip) Restore(publicKey string) error {
	return g.issue(revocation.KindRestore, publicKey, "restored")
}

// RevokeSelf is the panic action: this device revokes its own key.
func (g *Gossip) RevokeSelf(reason string) error {
	ts, err := revocation.SignSelfRevocation(g.deviceCert, reason, g.signer)
	if err != nil {
		return err
	}
	g.revoked.Add(ts)
	g.publishSoon()
	return nil
}

// LastHeard is when a valid record last arrived from another device.
func (g *Gossip) LastHeard() time.Time {
	g.mu.RLock()
	defer g.mu.RUnlock()
	return g.lastHeardAny
}

// QuarantineSelf quarantines this device (autopanic). Any node accepts it,
// since the tombstone carries this device's own certificate.
func (g *Gossip) QuarantineSelf(reason string) error {
	ts, err := revocation.SignSelf(revocation.KindQuarantine, g.deviceCert, reason, g.signer)
	if err != nil {
		return err
	}
	g.revoked.Add(ts)
	g.publishSoon()
	return nil
}

func (g *Gossip) issue(kind revocation.Kind, publicKey, reason string) error {
	if !g.canRevoke() {
		g.mu.RLock()
		mine := g.ownsKeyLocked(g.deviceCert.Owner, publicKey)
		g.mu.RUnlock()
		if mine && kind == revocation.KindQuarantine {
			return g.cutOffOwn(kind, publicKey, reason)
		}
		return fmt.Errorf("p2p: this device's roles don't grant revoke or admin")
	}
	ts, err := revocation.SignAt(kind, publicKey, reason, g.signer, g.revoked.NextStamp(publicKey))
	if err != nil {
		return err
	}
	g.revoked.Add(ts)
	g.publishSoon()
	return nil
}

func (g *Gossip) canRevoke() bool {
	gr := g.policy.Resolve(g.deviceCert.Roles)
	return gr.Has(roles.CapRevoke) || gr.Has(roles.CapAdmin)
}

// ChatMembers lists the devices this node knows, for room key handling:
// WireGuard key, certified roles, and whether they're cut off.
func (g *Gossip) ChatMembers() []chat.Member {
	g.mu.RLock()
	defer g.mu.RUnlock()
	out := make([]chat.Member, 0, len(g.records))
	for name, rec := range g.records {
		k, err := wgtypes.ParseKey(rec.PublicKey)
		if err != nil {
			continue
		}
		r := g.certRoles[name]
		if name == g.self.Name {
			r = g.deviceCert.Roles
		}
		out = append(out, chat.Member{Name: name, Key: k, Roles: r, CutOff: g.IsCutOff(rec.PublicKey)})
	}
	return out
}

// KeyFor returns the WireGuard key of a device this node has heard of.
func (g *Gossip) KeyFor(name string) (string, bool) {
	g.mu.RLock()
	defer g.mu.RUnlock()
	rec, ok := g.records[name]
	return rec.PublicKey, ok
}

// IsQuarantined reports whether a WireGuard key is currently quarantined.
func (g *Gossip) IsQuarantined(publicKey string) bool {
	if _, q := g.revoked.Quarantined(publicKey); q {
		return true
	}
	_, q := g.ownerCut(publicKey)
	return q
}

// IsCutOff reports whether a key is revoked or quarantined.
func (g *Gossip) IsCutOff(publicKey string) bool {
	return g.revoked.IsRevoked(publicKey) || g.IsQuarantined(publicKey)
}

// ownerCut is the cut-off of the identity a key belongs to (or came in
// through), by its co-owners.
func (g *Gossip) ownerCut(publicKey string) (revocation.OwnerCut, bool) {
	c, ok := g.keyCerts.Load(publicKey)
	if !ok {
		return revocation.OwnerCut{}, false
	}
	return g.owners.CutOff(c.(cert.Certificate))
}

// OwnerCut is the cut-off in force of a machine's identity, if any.
func (g *Gossip) OwnerCut(owner string) (revocation.OwnerCut, bool) { return g.owners.Of(owner) }

// Rolls are those known of a machine's identity.
func (g *Gossip) Rolls(owner string) []revocation.Roll {
	l, _ := g.owners.All(func(r revocation.Roll) bool { return r.Owner == owner })
	return l
}

// AddRoll and AddOwnerCut take in what this device signed, and pass it on.
func (g *Gossip) AddRoll(r revocation.Roll) bool {
	if !g.owners.AddRoll(r) {
		return false
	}
	g.saveOwners()
	g.publishSoon()
	return true
}

func (g *Gossip) AddOwnerCut(c revocation.OwnerCut) bool {
	if !g.owners.AddCut(c) {
		return false
	}
	g.saveOwners()
	g.publishSoon()
	return true
}

type savedOwners struct {
	Rolls []revocation.Roll     `json:"rolls"`
	Cuts  []revocation.OwnerCut `json:"cuts"`
}

func (g *Gossip) ownersFile() string {
	return filepath.Join(filepath.Dir(g.stateFile), "owner-cuts.json")
}

func (g *Gossip) loadOwners() {
	var s savedOwners
	raw, err := os.ReadFile(g.ownersFile())
	if err != nil || json.Unmarshal(raw, &s) != nil {
		return
	}
	for _, r := range s.Rolls {
		g.owners.AddRoll(r)
	}
	for _, c := range s.Cuts {
		g.owners.AddCut(c)
	}
}

func (g *Gossip) saveOwners() {
	if g.stateFile == "" {
		return
	}
	g.ownersMu.Lock()
	defer g.ownersMu.Unlock()
	var s savedOwners
	s.Rolls, s.Cuts = g.owners.All(func(revocation.Roll) bool { return true })
	b, _ := json.Marshal(s)
	tmp := g.ownersFile() + ".tmp"
	if os.WriteFile(tmp, b, 0o600) == nil {
		_ = os.Rename(tmp, g.ownersFile())
	}
}

func kindName(k revocation.Kind) string {
	if k == revocation.KindRevoke {
		return "revoke"
	}
	return string(k)
}

// Fetch assembles the current view of the network from the records
// heard so far, dropping any that have aged out.
func (g *Gossip) Fetch(_ context.Context) (coord.Network, error) {
	g.mu.RLock()
	defer g.mu.RUnlock()

	n := coord.Network{Policy: g.policy, Revoked: g.revoked.Keys(), Successions: cert.Successions()}
	for _, t := range g.revoked.QuarantinedKeys() {
		q := coord.Quarantine{PublicKey: t.RevokedKey, Since: time.UnixMilli(t.RevokedAt).UTC(), Reason: t.Reason}
		for _, rec := range g.records {
			if rec.PublicKey == t.RevokedKey {
				q.Name = rec.Name
			}
		}
		n.Quarantined = append(n.Quarantined, q)
	}
	for _, rec := range g.records {
		if c, ok := g.ownerCut(rec.PublicKey); ok {
			if _, q := g.revoked.Quarantined(rec.PublicKey); !q {
				n.Quarantined = append(n.Quarantined, coord.Quarantine{PublicKey: rec.PublicKey, Name: rec.Name, Since: time.UnixMilli(c.At).UTC(),
					Reason: "cut off by a co-owner of " + c.Name})
			}
		}
	}
	cutoff := time.Now().Add(-g.ttl)
	for _, rec := range g.records {
		// Our own record never expires: we know we are here.
		if rec.Name != g.self.Name && rec.AnnouncedAt.Before(cutoff) {
			continue
		}
		d := rec.Device()
		o := g.certOwners[rec.Name]
		if rec.Name == g.self.Name {
			o = cert.Owner{ID: g.deviceCert.Owner, Name: g.deviceCert.OwnerName}
		}
		d.Owner, d.OwnerName = o.ID, o.Name
		d.Mobile = g.certMobile[rec.Name]
		if rec.Name == g.self.Name {
			d.Mobile = g.deviceCert.Mobile
		}
		if d.Endpoint == "" && rec.Name != g.self.Name {
			d.Endpoint = g.observedEndpoint(rec)
		}
		if rec.Name != g.self.Name {
			d.LAN = g.lanEndpoint(rec)
		}
		d.OnionKey = rec.OnionKey
		n.Devices = append(n.Devices, d)
		// A device's own offers and grants, as it signed them; it may
		// offer only what it forwards itself.
		if o := rec.Offers; o != nil && !g.revoked.IsRevoked(rec.PublicKey) {
			var shares []roles.Netshare
			var grants []roles.Grant
			for _, sh := range o.Netshares {
				sh.Via, sh.OfferedBy = rec.Name, rec.Name
				shares = append(shares, sh)
			}
			for _, gr := range o.Grants {
				gr.IssuedBy = rec.Name
				grants = append(grants, gr)
			}
			if roles.ValidateOffers(rec.Name, shares, grants) == nil {
				n.Policy.Netshares = append(slices.Clone(n.Policy.Netshares), shares...)
				n.Policy.Grants = append(slices.Clone(n.Policy.Grants), grants...)
			}
			// The machine itself, shared by its owner (gaming): booked on
			// the machine, which keeps its own calendar.
			for _, r := range o.Resources {
				r.Device, r.OfferedBy = rec.Name, rec.Name
				one := roles.Policy{Roles: n.Policy.Roles, Resources: []roles.Resource{r}}
				if one.Validate() == nil {
					n.Policy.Resources = append(slices.Clone(n.Policy.Resources), r)
					for _, h := range o.Holds {
						if h.Resource == r.Name {
							n.Policy.Holds = append(slices.Clone(n.Policy.Holds), h)
						}
					}
				}
			}
		}
	}
	return n, nil
}

// observedEndpoint derives a WireGuard endpoint for a device that didn't
// advertise one: the IP our libp2p connection to it runs over (for a
// device behind NAT, its NAT's public IP) plus its WireGuard port.
// Relayed libp2p connections don't count — that IP is the relay's.
func (g *Gossip) observedEndpoint(rec Record) string {
	if rec.ListenPort <= 0 || rec.ListenPort > 65535 {
		return ""
	}
	id, ok := peerIDOf(rec)
	if !ok {
		return ""
	}
	for _, c := range g.node.Host().Network().ConnsToPeer(id) {
		if c.Stat().Limited {
			continue
		}
		ip, err := manet.ToIP(c.RemoteMultiaddr())
		if err != nil || ip.IsLoopback() {
			continue
		}
		return net.JoinHostPort(ip.String(), strconv.Itoa(rec.ListenPort))
	}
	return ""
}

// peerIDOf extracts the libp2p peer ID a (verified) record advertises.
func peerIDOf(rec Record) (peer.ID, bool) {
	for _, s := range rec.P2PAddrs {
		m, err := ma.NewMultiaddr(s)
		if err != nil {
			continue
		}
		if info, err := peer.AddrInfoFromP2pAddr(m); err == nil {
			return info.ID, true
		}
	}
	return "", false
}

// IsRevoked reports whether a WireGuard public key has been revoked by a
// verified tombstone.
func (g *Gossip) IsRevoked(publicKey string) bool {
	return g.revoked.IsRevoked(publicKey)
}

// addRevoker registers a signing key as authorized to sign tombstones.
// Caller must hold the lock.
func (g *Gossip) addRevoker(signingKey string) {
	for _, k := range g.revokers {
		if k == signingKey {
			return
		}
	}
	g.revokers = append(g.revokers, signingKey)
}

// Close leaves the topic.
func (g *Gossip) Close() error {
	g.sub.Cancel()
	return g.topic.Close()
}

// takeSuccessions records new successions, drops the records of devices
// whose certificates no longer count, and passes them on.
func (g *Gossip) takeSuccessions(l []cert.Succession) {
	learned := false
	for _, x := range l {
		if ok, err := cert.Accept(x, g.anchors); ok {
			learned = true
			g.logger.Warn("an owner key was retired", "key", x.Old, "successor", x.New.Key)
		} else if err != nil {
			g.logger.Warn("ignoring a succession", "err", err)
		}
	}
	if !learned {
		return
	}
	g.mu.Lock()
	for name, raw := range g.signed {
		var sr cert.SignedRecord
		if name == g.self.Name || json.Unmarshal(raw, &sr) != nil || sr.VerifyRecord(g.anchors) == nil {
			continue
		}
		g.logger.Warn("a device's certificate no longer counts", "device", name)
		delete(g.signed, name)
		delete(g.records, name)
		g.dirty = true
	}
	g.mu.Unlock()
	g.publishSoon()
}

// AddSuccession records a succession made here and spreads it.
func (g *Gossip) AddSuccession(x cert.Succession) error {
	if err := x.Verify(g.anchors); err != nil && !cert.Retired(x.Old) {
		return err
	}
	g.takeSuccessions([]cert.Succession{x})
	g.publishSoon()
	return nil
}

// ownsKeyLocked: owner owns the device with WireGuard key wg. Callers
// hold g.mu.
func (g *Gossip) ownsKeyLocked(owner, wg string) bool {
	if owner == "" {
		return false
	}
	for name, rec := range g.records {
		if rec.PublicKey == wg {
			return g.certOwners[name].ID == owner
		}
	}
	return false
}

// PublishSoon pushes this device's record out now (its addresses changed).
func (g *Gossip) PublishSoon() { g.publishSoon() }
