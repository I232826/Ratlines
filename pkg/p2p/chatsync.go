package p2p

import (
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"sync"
	"time"

	"github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/libp2p/go-libp2p/core/protocol"

	"github.com/I232826/Ratlines/pkg/cert"
	"github.com/I232826/Ratlines/pkg/chat"
	"github.com/I232826/Ratlines/pkg/roles"
)

// Chat sync: anti-entropy between pairs of peers over a direct stream.
//
// Pubsub can't be used for chat: any peer on the network can subscribe
// to any topic, so it can't keep a room away from devices whose roles
// don't allow reading it, and it only reaches peers online at that
// moment. Instead each pair of connected peers periodically:
//
//  1. exchange signed hellos (device cert + a signature binding it to
//     both libp2p peer IDs, which the libp2p secure channel has already
//     authenticated), so each side knows which device, and so which
//     roles, it is talking to;
//  2. exchange fingerprints of the ops each holds *that the other may
//     read*;
//  3. send each other exactly the ops the other lacks, again only from
//     rooms the other may read.
//
// A node that was offline catches up on its next sync with anyone.
const chatProtocol = protocol.ID("/ratlines/chat/1.0.0")

// InventoryProtocol syncs the network's inventory, kept as chat is.
const InventoryProtocol = protocol.ID("/ratlines/inventory/1.0.0")

const (
	chatSyncTimeout  = 30 * time.Second
	chatMaxSyncBytes = 32 << 20
	chatHelloSkew    = 2 * time.Minute
	// DefaultChatSyncInterval is how often each peer is synced with even
	// when nothing changed locally.
	DefaultChatSyncInterval = 20 * time.Second
)

// ChatSyncConfig is the local material chat sync needs.
type ChatSyncConfig struct {
	DeviceCert cert.Certificate
	Signer     *cert.SigningIdentity
	Anchors    cert.TrustAnchors
	Policy     roles.Policy
	Revoked    chat.Revoked
	Interval   time.Duration
	// Protocol is what it's spoken over (default: chat's).
	Protocol protocol.ID
	// Encryption: this device as a key holder, and the members it knows
	// (from gossip). With Members nil, messages are sent in plaintext.
	Self    chat.Member
	Members func() []chat.Member
}

// ChatSync keeps this node's chat replica in sync with its peers.
type ChatSync struct {
	node   *Node
	store  *chat.Store
	cfg    ChatSyncConfig
	logger *slog.Logger
	kick   chan struct{}

	mu      sync.Mutex
	running map[peer.ID]bool
}

// NewChatSync registers the sync protocol and starts syncing with
// connected peers until ctx is cancelled.
func NewChatSync(ctx context.Context, n *Node, store *chat.Store, cfg ChatSyncConfig, logger *slog.Logger) *ChatSync {
	if logger == nil {
		logger = slog.Default()
	}
	if cfg.Interval <= 0 {
		cfg.Interval = DefaultChatSyncInterval
	}
	if cfg.Protocol == "" {
		cfg.Protocol = chatProtocol
	}
	c := &ChatSync{node: n, store: store, cfg: cfg, logger: logger, kick: make(chan struct{}, 1), running: map[peer.ID]bool{}}
	n.Host().SetStreamHandler(cfg.Protocol, c.handle)
	go c.loop(ctx)
	return c
}

// Publish signs op as this device, adds it locally and pushes it out.
func (c *ChatSync) Publish(op chat.Op) (cert.SignedRecord, error) {
	op.Author = c.cfg.DeviceCert.Name
	if op.At == 0 {
		op.At = time.Now().UnixMilli()
	}
	// Encrypt messages: make sure the room's readers hold the right key
	// (rotating it if someone was cut off), then seal under it.
	if op.Kind == chat.KindMessage && op.Body != "" && c.cfg.Members != nil {
		pre, keyID, key, err := c.store.PlanKeys(op.Room, c.cfg.Self, c.cfg.Members(), c.cfg.Revoked, true)
		if err != nil {
			return cert.SignedRecord{}, err
		}
		if keyID != "" {
			for _, kop := range pre {
				if _, err := c.add(kop); err != nil {
					return cert.SignedRecord{}, err
				}
			}
			op.KeyID = keyID
			if err := chat.SealMessage(&op, key, op.Body); err != nil {
				return cert.SignedRecord{}, err
			}
		}
	}
	sr, err := c.add(op)
	if err != nil {
		return cert.SignedRecord{}, err
	}
	c.Kick()
	return sr, nil
}

// add signs op as this device and adds it to the local replica.
func (c *ChatSync) add(op chat.Op) (cert.SignedRecord, error) {
	op.Author = c.cfg.DeviceCert.Name
	if op.At == 0 {
		op.At = time.Now().UnixMilli()
	}
	sr, err := chat.Sign(op, c.cfg.DeviceCert, c.cfg.Signer)
	if err != nil {
		return cert.SignedRecord{}, err
	}
	if _, err := c.store.Add(sr); err != nil {
		return cert.SignedRecord{}, err
	}
	return sr, nil
}

// grantKeys gives every room key we hold to readers who don't have it
// yet (new members get the room's history this way).
func (c *ChatSync) grantKeys() {
	if c.cfg.Members == nil {
		return
	}
	members := c.cfg.Members()
	granted := 0
	for _, room := range c.store.KnownRooms() {
		pre, _, _, err := c.store.PlanKeys(room, c.cfg.Self, members, c.cfg.Revoked, false)
		if err != nil {
			continue
		}
		for _, op := range pre {
			if _, err := c.add(op); err == nil {
				granted++
			}
		}
	}
	if granted > 0 {
		c.logger.Info("chat: granted room keys", "grants", granted)
		c.Kick()
	}
}

// Name is this device's name (the author of what it publishes).
func (c *ChatSync) Name() string { return c.cfg.DeviceCert.Name }

// Kick schedules a sync round with every peer now.
func (c *ChatSync) Kick() {
	select {
	case c.kick <- struct{}{}:
	default:
	}
}

func (c *ChatSync) loop(ctx context.Context) {
	t := time.NewTicker(c.cfg.Interval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			c.grantKeys()
		case <-c.kick:
		}
		for _, p := range c.node.Peers() {
			go c.syncWith(ctx, p)
		}
	}
}

// SyncWith runs one sync round with p (exported for tests).
func (c *ChatSync) SyncWith(ctx context.Context, p peer.ID) error {
	return c.syncWithErr(ctx, p)
}

func (c *ChatSync) syncWith(ctx context.Context, p peer.ID) {
	c.mu.Lock()
	if c.running[p] {
		c.mu.Unlock()
		return
	}
	c.running[p] = true
	c.mu.Unlock()
	defer func() {
		c.mu.Lock()
		delete(c.running, p)
		c.mu.Unlock()
	}()
	if err := c.syncWithErr(ctx, p); err != nil {
		c.logger.Debug("chat sync failed", "peer", p, "err", err)
	}
}

func (c *ChatSync) syncWithErr(ctx context.Context, p peer.ID) error {
	ctx, cancel := context.WithTimeout(ctx, chatSyncTimeout)
	defer cancel()
	s, err := c.node.Host().NewStream(ctx, p, c.cfg.Protocol)
	if err != nil {
		return err // e.g. the peer doesn't run chat sync
	}
	defer s.Close()
	_ = s.SetDeadline(time.Now().Add(chatSyncTimeout))
	enc, dec := json.NewEncoder(s), json.NewDecoder(io.LimitReader(s, chatMaxSyncBytes))

	if err := enc.Encode(c.hello(p)); err != nil {
		return err
	}
	var theirs chatHello
	if err := dec.Decode(&theirs); err != nil {
		return err
	}
	viewer, err := c.verifyHello(theirs, p)
	if err != nil {
		_ = s.Reset()
		return err
	}
	return c.exchange(enc, dec, viewer, true, theirs.Cert.Name)
}

func (c *ChatSync) handle(s network.Stream) {
	defer s.Close()
	_ = s.SetDeadline(time.Now().Add(chatSyncTimeout))
	remote := s.Conn().RemotePeer()
	enc, dec := json.NewEncoder(s), json.NewDecoder(io.LimitReader(s, chatMaxSyncBytes))

	var theirs chatHello
	if err := dec.Decode(&theirs); err != nil {
		_ = s.Reset()
		return
	}
	viewer, err := c.verifyHello(theirs, remote)
	if err != nil {
		c.logger.Warn("chat sync: rejected peer", "peer", remote, "err", err)
		_ = s.Reset()
		return
	}
	if err := enc.Encode(c.hello(remote)); err != nil {
		return
	}
	if err := c.exchange(enc, dec, viewer, false, theirs.Cert.Name); err != nil {
		c.logger.Debug("chat sync failed", "peer", remote, "err", err)
	}
}

// exchange runs steps 2 and 3. The initiator writes first at each step,
// the responder reads first, so neither side blocks on a full buffer.
func (c *ChatSync) exchange(enc *json.Encoder, dec *json.Decoder, peerView chat.Viewer, initiator bool, peerName string) error {
	allowed := c.store.SyncFilter(peerView)
	mine := c.store.Fingerprints(allowed)

	var theirs map[string]string
	if err := step(enc, dec, initiator, mine, &theirs); err != nil {
		return err
	}
	send := c.store.Missing(theirs, allowed)
	var recv []cert.SignedRecord
	if err := step(enc, dec, initiator, send, &recv); err != nil {
		return err
	}
	added, rejected, err := c.store.AddAll(recv)
	if rejected > 0 {
		c.logger.Warn("chat sync: rejected invalid ops", "from", peerName, "count", rejected)
	}
	if added > 0 {
		c.logger.Info("chat sync: received", "from", peerName, "ops", added)
		c.Kick() // pass it on to our other peers
	}
	return err
}

// exchangeWith runs steps 2 and 3 over a stream authenticated some other
// way (Bluetooth), with the device holding peerCert, already verified.
func (c *ChatSync) exchangeWith(enc *json.Encoder, dec *json.Decoder, peerCert cert.Certificate, initiator bool) error {
	if c.cfg.Revoked != nil && c.cfg.Revoked(peerCert.PublicKey) {
		return fmt.Errorf("device %q is revoked", peerCert.Name)
	}
	return c.exchange(enc, dec, chat.ViewerFor(c.cfg.Policy, peerCert.Roles), initiator, peerCert.Name)
}

func step(enc *json.Encoder, dec *json.Decoder, writeFirst bool, out, in any) error {
	if writeFirst {
		if err := enc.Encode(out); err != nil {
			return err
		}
		return dec.Decode(in)
	}
	if err := dec.Decode(in); err != nil {
		return err
	}
	return enc.Encode(out)
}

type chatHello struct {
	Cert cert.Certificate `json:"cert"`
	From string           `json:"from"`
	To   string           `json:"to"`
	At   int64            `json:"at"`
	Sig  string           `json:"sig"`
}

func helloBytes(from, to string, at int64) []byte {
	return []byte(fmt.Sprintf("ratlines-chat-hello-v1\n%s\n%s\n%d", from, to, at))
}

func (c *ChatSync) hello(to peer.ID) chatHello {
	from, at := c.node.ID().String(), time.Now().Unix()
	sig := ed25519.Sign(c.cfg.Signer.Private, helloBytes(from, to.String(), at))
	return chatHello{Cert: c.cfg.DeviceCert, From: from, To: to.String(), At: at, Sig: hex.EncodeToString(sig)}
}

// verifyHello checks that the peer on this connection holds the device
// certificate it presents, and returns that device's view rights.
func (c *ChatSync) verifyHello(h chatHello, remote peer.ID) (chat.Viewer, error) {
	if err := h.Cert.Verify(c.cfg.Anchors); err != nil {
		return chat.Viewer{}, err
	}
	if h.From != remote.String() || h.To != c.node.ID().String() {
		return chat.Viewer{}, fmt.Errorf("hello is for a different connection")
	}
	if d := time.Since(time.Unix(h.At, 0)); d > chatHelloSkew || d < -chatHelloSkew {
		return chat.Viewer{}, fmt.Errorf("hello timestamp outside the allowed clock skew")
	}
	pub, err := cert.ParsePublicKey(h.Cert.SigningKey)
	if err != nil {
		return chat.Viewer{}, err
	}
	sig, err := hex.DecodeString(h.Sig)
	if err != nil || !ed25519.Verify(pub, helloBytes(h.From, h.To, h.At), sig) {
		return chat.Viewer{}, fmt.Errorf("hello signature invalid")
	}
	if c.cfg.Revoked != nil && c.cfg.Revoked(h.Cert.PublicKey) {
		return chat.Viewer{}, fmt.Errorf("device %q is revoked", h.Cert.Name)
	}
	return chat.ViewerFor(c.cfg.Policy, h.Cert.Roles), nil
}
