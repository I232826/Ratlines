package p2p

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net"
	"strconv"
	"sync"
	"time"

	pubsub "github.com/libp2p/go-libp2p-pubsub"
	"github.com/libp2p/go-libp2p/core/peer"
	ma "github.com/multiformats/go-multiaddr"
	manet "github.com/multiformats/go-multiaddr/net"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"

	"ratlines/pkg/cert"
	"ratlines/pkg/chat"
	"ratlines/pkg/coord"
	"ratlines/pkg/revocation"
	"ratlines/pkg/roles"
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
	Name        string                 `json:"name"`
	PublicKey   string                 `json:"public_key"`
	MeshIP      string                 `json:"mesh_ip"`
	Endpoint    string                 `json:"endpoint,omitempty"`
	Roles       []string               `json:"roles"`
	Tombstones  []revocation.Tombstone `json:"tombstones,omitempty"`
	AnnouncedAt time.Time              `json:"announced_at"`
	// P2PAddrs are this device's libp2p addresses (with /p2p/ID). Other
	// nodes remember them and dial them directly, so the network stays
	// connected when the bootstrap node goes away.
	P2PAddrs []string `json:"p2p_addrs,omitempty"`
	// ListenPort is the device's WireGuard port and LocalEndpoints its
	// LAN addresses. Without -advertise, peers combine the port with the
	// IP they see this device's libp2p connection come from (its NAT's
	// public IP) to form the endpoint they dial.
	ListenPort     int      `json:"listen_port,omitempty"`
	LocalEndpoints []string `json:"local_endpoints,omitempty"`
	// Relay marks an always-on node (a DHT server) that forwards
	// WireGuard packets between members that can't connect directly.
	Relay bool `json:"relay,omitempty"`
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
	// heard is when we last received a valid record from each device,
	// by our own clock (record timestamps are the sender's claim).
	heard map[string]time.Time
	// certRoles are each device's certified roles — what the dead-man's
	// switch goes by, not the roles a record merely claims.
	certRoles map[string][]string
	// observingSince is when our current unbroken run of hearing gossip
	// began. The watchdog only judges others' silence after observing for
	// longer than the grace itself (a laptop waking after two days must
	// not quarantine everyone whose old record it still holds).
	observingSince time.Time
	lastHeardAny   time.Time
	pushNow        chan struct{}

	relayOnce sync.Once
	wgRelay   *wgRelay
	revoked   *revocation.Store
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
		revoked:        revocation.NewStore(),
		heard:          make(map[string]time.Time),
		certRoles:      make(map[string][]string),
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

	go g.readLoop(ctx)
	go g.announceLoop(ctx)

	return g, nil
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

		var sr cert.SignedRecord
		if err := json.Unmarshal(msg.Data, &sr); err != nil {
			g.logger.Warn("ignoring malformed signed record", "from", msg.ReceivedFrom.String(), "err", err)
			continue
		}

		if err := sr.VerifyRecord(g.anchors); err != nil {
			g.logger.Warn("ignoring record with invalid certificate/signature",
				"from", msg.ReceivedFrom.String(), "err", err)
			continue
		}

		var rec Record
		if err := json.Unmarshal(sr.Record, &rec); err != nil {
			g.logger.Warn("ignoring malformed inner record", "from", msg.ReceivedFrom.String(), "err", err)
			continue
		}
		if err := rec.Device().Validate(); err != nil {
			g.logger.Warn("ignoring invalid device record", "from", msg.ReceivedFrom.String(), "err", err)
			continue
		}

		// The cert binds a name and WireGuard key — reject records that
		// don't match, even if the signatures are valid.
		if rec.Name != sr.Cert.Name {
			g.logger.Warn("record name does not match certificate",
				"record", rec.Name, "cert", sr.Cert.Name)
			continue
		}
		if rec.PublicKey != sr.Cert.PublicKey {
			g.logger.Warn("record key does not match certificate",
				"record", rec.PublicKey, "cert", sr.Cert.PublicKey)
			continue
		}

		if rec.Name == g.self.Name {
			g.logger.Warn("ignoring record claiming our own device name",
				"name", rec.Name, "from", msg.ReceivedFrom.String())
			continue
		}

		g.mu.Lock()
		g.records[rec.Name] = rec
		now := time.Now()
		if !g.lastHeardAny.IsZero() && now.Sub(g.lastHeardAny) > 2*g.interval {
			g.observingSince = now // we were cut off from gossip; start over
		}
		g.lastHeardAny = now
		g.heard[rec.Name] = now
		g.certRoles[rec.Name] = sr.Cert.Roles

		// If this peer's cert grants revoke capability, trust its signing
		// key for tombstone verification.
		peerGrants := g.policy.Resolve(sr.Cert.Roles)
		if peerGrants.Has(roles.CapRevoke) || peerGrants.Has(roles.CapAdmin) {
			g.addRevoker(sr.Cert.SigningKey)
		}

		learned := false
		for _, ts := range rec.Tombstones {
			if err := ts.Verify(g.anchors, g.revokers); err != nil {
				g.logger.Warn("ignoring unverified tombstone", "key", ts.RevokedKey, "err", err)
				continue
			}
			if g.revoked.Add(ts) {
				learned = true
				g.logger.Warn("learned of a cut-off device", "key", ts.RevokedKey, "kind", kindName(ts.Kind), "reason", ts.Reason)
			}
		}
		g.mu.Unlock()

		// Fast path: pass a new revocation/quarantine on right away
		// rather than at our next scheduled announcement.
		if learned {
			g.publishSoon()
		}

		// The record is verified; remember where this device can be
		// dialed so we can reach it without going through anyone else.
		g.node.Remember(rec.P2PAddrs)
	}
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
	return g.topic.Publish(ctx, body)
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
	if !g.canRevoke() {
		return fmt.Errorf("p2p: this device's roles don't grant revoke or admin")
	}
	return g.Revoke(publicKey, reason)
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

func (g *Gossip) issue(kind revocation.Kind, publicKey, reason string) error {
	if !g.canRevoke() {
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
	_, q := g.revoked.Quarantined(publicKey)
	return q
}

// IsCutOff reports whether a key is revoked or quarantined.
func (g *Gossip) IsCutOff(publicKey string) bool {
	return g.revoked.IsRevoked(publicKey) || g.IsQuarantined(publicKey)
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

	n := coord.Network{Policy: g.policy, Revoked: g.revoked.Keys()}
	for _, t := range g.revoked.QuarantinedKeys() {
		q := coord.Quarantine{PublicKey: t.RevokedKey, Since: time.UnixMilli(t.RevokedAt).UTC(), Reason: t.Reason}
		for _, rec := range g.records {
			if rec.PublicKey == t.RevokedKey {
				q.Name = rec.Name
			}
		}
		n.Quarantined = append(n.Quarantined, q)
	}
	cutoff := time.Now().Add(-g.ttl)
	for _, rec := range g.records {
		// Our own record never expires: we know we are here.
		if rec.Name != g.self.Name && rec.AnnouncedAt.Before(cutoff) {
			continue
		}
		d := rec.Device()
		if d.Endpoint == "" && rec.Name != g.self.Name {
			d.Endpoint = g.observedEndpoint(rec)
		}
		n.Devices = append(n.Devices, d)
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
