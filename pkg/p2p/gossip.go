package p2p

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"sync"
	"time"

	pubsub "github.com/libp2p/go-libp2p-pubsub"
	"github.com/libp2p/go-libp2p/core/peer"

	"ratlines/pkg/coord"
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
// Authenticity comes from pubsub message signing: libp2p signs every
// message with the sender's host key and rejects unsigned or badly
// signed ones, so a record cannot be forged by another network member
// without that member's host key. What it does *not* yet prove is that
// a given host key is entitled to claim a given device name or role —
// that binding is what enrollment certificates (ARCHITECTURE.md §2)
// will provide. Until then, any node holding the network key can claim
// any name, so the PSK is the real trust boundary.
type Record struct {
	Name        string    `json:"name"`
	PublicKey   string    `json:"public_key"`
	MeshIP      string    `json:"mesh_ip"`
	Endpoint    string    `json:"endpoint,omitempty"`
	Roles       []string  `json:"roles"`
	Revoked     []string  `json:"revoked,omitempty"`
	AnnouncedAt time.Time `json:"announced_at"`
}

// Device converts a record into coordination state.
func (r Record) Device() coord.Device {
	return coord.Device{
		Name:      r.Name,
		PublicKey: r.PublicKey,
		MeshIP:    r.MeshIP,
		Endpoint:  r.Endpoint,
		Roles:     r.Roles,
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

	topic  *pubsub.Topic
	sub    *pubsub.Subscription
	hostID peer.ID

	mu      sync.RWMutex
	records map[string]Record // by device name
	revoked map[string]bool   // by wireguard public key
}

// NewGossip joins the device topic and starts collecting announcements.
// self describes this device; policy is the locally configured role set.
func NewGossip(ctx context.Context, n *Node, self Record, policy roles.Policy, logger *slog.Logger) (*Gossip, error) {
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
		self:     self,
		policy:   policy,
		logger:   logger,
		interval: republishInterval,
		ttl:      RecordTTL,
		topic:    topic,
		sub:      sub,
		hostID:   n.ID(),
		records:  make(map[string]Record),
		revoked:  make(map[string]bool),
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
		// Skip our own announcements; we already hold that record.
		if msg.ReceivedFrom == g.hostID {
			continue
		}

		var rec Record
		if err := json.Unmarshal(msg.Data, &rec); err != nil {
			g.logger.Warn("ignoring malformed device record", "from", msg.ReceivedFrom.String(), "err", err)
			continue
		}
		if err := rec.Device().Validate(); err != nil {
			g.logger.Warn("ignoring invalid device record", "from", msg.ReceivedFrom.String(), "err", err)
			continue
		}
		if rec.Name == g.self.Name {
			g.logger.Warn("ignoring record claiming our own device name",
				"name", rec.Name, "from", msg.ReceivedFrom.String())
			continue
		}

		g.mu.Lock()
		g.records[rec.Name] = rec
		for _, k := range rec.Revoked {
			g.revoked[k] = true
		}
		g.mu.Unlock()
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

// Publish sends this device's current record to the network.
func (g *Gossip) Publish(ctx context.Context) error {
	g.mu.Lock()
	g.self.AnnouncedAt = time.Now().UTC()
	g.self.Revoked = g.revokedKeys()
	rec := g.self
	g.records[rec.Name] = rec
	g.mu.Unlock()

	body, err := json.Marshal(rec)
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
	if a.Endpoint != "" {
		g.SetEndpoint(a.Endpoint)
	}
	return g.Publish(ctx)
}

// Revoke marks a WireGuard public key untrusted and spreads that to the
// rest of the network on the next announcement. Revocations are sticky:
// once a node has heard one it keeps republishing it, so the tombstone
// survives the revoking node going offline.
func (g *Gossip) Revoke(publicKey string) {
	g.mu.Lock()
	g.revoked[publicKey] = true
	g.mu.Unlock()
}

// revokedKeys returns the revocation set. Caller must hold the lock.
func (g *Gossip) revokedKeys() []string {
	if len(g.revoked) == 0 {
		return nil
	}
	out := make([]string, 0, len(g.revoked))
	for k := range g.revoked {
		out = append(out, k)
	}
	return out
}

// Fetch assembles the current view of the network from the records
// heard so far, dropping any that have aged out.
func (g *Gossip) Fetch(_ context.Context) (coord.Network, error) {
	g.mu.RLock()
	defer g.mu.RUnlock()

	n := coord.Network{Policy: g.policy, Revoked: g.revokedKeys()}
	cutoff := time.Now().Add(-g.ttl)
	for _, rec := range g.records {
		// Our own record never expires: we know we are here.
		if rec.Name != g.self.Name && rec.AnnouncedAt.Before(cutoff) {
			continue
		}
		n.Devices = append(n.Devices, rec.Device())
	}
	return n, nil
}

// Close leaves the topic.
func (g *Gossip) Close() error {
	g.sub.Cancel()
	return g.topic.Close()
}
