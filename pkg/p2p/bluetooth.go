package p2p

import (
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/libp2p/go-libp2p/core/sec"
	"github.com/libp2p/go-libp2p/p2p/security/noise"

	"github.com/I232826/Ratlines/pkg/bluetooth"
	"github.com/I232826/Ratlines/pkg/cert"
)

// Bluetooth gossip: network state over Bluetooth when IP is gone.
//
// Devices advertise their Bluetooth address in their gossip record, so
// every device learns its peers' addresses while the mesh works. When a
// device can't reach a peer over libp2p, it tries Bluetooth instead:
//
//  1. a libp2p Noise handshake over the raw Bluetooth stream, with each
//     side's libp2p host key, so the channel is encrypted and both ends
//     know which peer ID they're talking to;
//  2. signed hellos binding the device certificate to those peer IDs
//     (revoked and quarantined devices are turned away);
//  3. a digest exchange of the signed device records each holds, then
//     the records the other is missing or has older versions of;
//  4. a chat sync round, as over libp2p.
//
// Records are store-and-forward: anything learned over Bluetooth is
// passed on, both on later Bluetooth syncs (so state crosses chains of
// devices in range of each other) and onto pubsub (so a node with IP
// bridges a device that only it can reach into the rest of the network).
// Records only ever replace older ones, so stale copies arriving late
// change nothing. When IP comes back, libp2p reconnects and Bluetooth
// dialing stops on its own; the states have been merging all along.

const (
	btNoiseProtocol = "/ratlines/bt-noise/1.0.0"
	btSessionTime   = 90 * time.Second
	btDialTimeout   = 15 * time.Second
	btMaxBytes      = 32 << 20
	btHelloSkew     = 10 * time.Minute // partitioned devices' clocks drift
	// DefaultBTInterval is how often unreachable peers are tried.
	DefaultBTInterval = 20 * time.Second
	btMaxBackoff      = 10 * time.Minute
)

// BTSync runs Bluetooth gossip for one node.
type BTSync struct {
	node     *Node
	g        *Gossip
	chat     *ChatSync
	radio    bluetooth.Radio
	secure   *noise.Transport
	interval time.Duration
	logger   *slog.Logger
	kick     chan struct{}

	started time.Time

	mu      sync.Mutex
	backoff map[string]btBackoff // by Bluetooth address
	busy    map[peer.ID]bool
	last    map[string]time.Time // last good sync, by device name
	hinted  map[string]bool      // pairing advice already logged, by device name
}

type btBackoff struct {
	wait time.Duration
	next time.Time
}

// BTStatus is one device's Bluetooth state, for status pages.
type BTStatus struct {
	Name     string    `json:"name"`
	Addr     string    `json:"addr"`
	LastSync time.Time `json:"last_sync,omitempty"`
}

// StartBluetooth advertises radio's address in this node's gossip record
// and runs Bluetooth gossip until ctx is cancelled. chat may be nil.
func StartBluetooth(ctx context.Context, n *Node, g *Gossip, chat *ChatSync, radio bluetooth.Radio, interval time.Duration, logger *slog.Logger) (*BTSync, error) {
	if logger == nil {
		logger = slog.Default()
	}
	if interval <= 0 {
		interval = DefaultBTInterval
	}
	key := n.Host().Peerstore().PrivKey(n.ID())
	if key == nil {
		return nil, errors.New("p2p: no host key for Bluetooth")
	}
	secure, err := noise.New(btNoiseProtocol, key, nil)
	if err != nil {
		return nil, err
	}
	l, err := radio.Listen()
	if err != nil {
		return nil, err
	}
	b := &BTSync{
		node: n, g: g, chat: chat, radio: radio, secure: secure, interval: interval, logger: logger,
		started: time.Now(), kick: make(chan struct{}, 1), backoff: map[string]btBackoff{}, busy: map[peer.ID]bool{}, last: map[string]time.Time{}, hinted: map[string]bool{},
	}
	go func() { <-ctx.Done(); l.Close() }()
	go b.accept(ctx, l)
	go b.loop(ctx)
	if radio.Addr() != "" {
		g.SetBTAddr(radio.Addr())
	}
	if a, ok := radio.(interface{ AdvertiseError() error }); ok && a.AdvertiseError() != nil {
		logger.Warn("bluetooth: not advertising, so nearby devices can't connect to this one; run the agent as root, or advertise with: bluetoothctl advertise on", "err", a.AdvertiseError())
	}
	logger.Info("bluetooth gossip on", "addr", radio.Addr())
	return b, nil
}

// dialOnly: the radio can't be dialed (the Android bridge), so this side
// always dials, whatever the tie-break says.
func (b *BTSync) dialOnly() bool {
	d, ok := b.radio.(interface{ DialOnly() bool })
	return ok && d.DialOnly()
}

// Addr is this device's Bluetooth address.
func (b *BTSync) Addr() string { return b.radio.Addr() }

// Peers reports the devices known to have Bluetooth and when each was
// last synced with over it.
func (b *BTSync) Peers() []BTStatus {
	b.mu.Lock()
	defer b.mu.Unlock()
	var out []BTStatus
	for _, p := range b.g.BTPeers() {
		out = append(out, BTStatus{Name: p.Name, Addr: p.Addr, LastSync: b.last[p.Name]})
	}
	return out
}

// Kick runs a round now.
func (b *BTSync) Kick() {
	select {
	case b.kick <- struct{}{}:
	default:
	}
}

func (b *BTSync) loop(ctx context.Context) {
	t := time.NewTicker(b.interval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		case <-b.kick:
		}
		b.round(ctx)
	}
}

// round tries every peer we can't reach over libp2p, one at a time (an
// adapter handles few connections, and a failed page takes seconds).
func (b *BTSync) round(ctx context.Context) {
	for _, p := range b.g.BTPeers() {
		if ctx.Err() != nil {
			return
		}
		if b.node.Host().Network().Connectedness(p.ID) == network.Connected {
			continue // reachable over IP: nothing for Bluetooth to do
		}
		b.mu.Lock()
		bo := b.backoff[p.Addr]
		skip := time.Now().Before(bo.next) || b.busy[p.ID]
		// Both ends would dial each other at once and collide; the one
		// with the lower peer ID dials. The other steps in only if that
		// hasn't produced a sync for a while (its radio may be the one
		// that can't page).
		if b.node.ID() > p.ID && !b.dialOnly() {
			since := b.started
			if b.last[p.Name].After(since) {
				since = b.last[p.Name]
			}
			skip = skip || time.Since(since) < 3*b.interval
		}
		b.mu.Unlock()
		if skip {
			continue
		}
		err := b.dial(ctx, p)
		b.mu.Lock()
		if err != nil {
			bo.wait = min(max(2*bo.wait, b.interval), btMaxBackoff)
			bo.next = time.Now().Add(bo.wait)
			b.backoff[p.Addr] = bo
		} else {
			delete(b.backoff, p.Addr)
		}
		b.mu.Unlock()
		if err != nil {
			b.logger.Debug("bluetooth: no sync", "peer", p.Name, "addr", p.Addr, "err", err)
			b.maybeHint(p, err)
		}
	}
}

// maybeHint explains the one failure people can fix: on desktops,
// bluetoothd drops an unpaired link as soon as one of its own plugins
// wants an encrypted read from the other device (PipeWire's Bluetooth
// MIDI service is enough), and the socket sees "permission denied".
func (b *BTSync) maybeHint(p BTPeer, err error) {
	if !errors.Is(err, syscall.EACCES) && !strings.Contains(err.Error(), "permission denied") {
		return
	}
	b.mu.Lock()
	seen := b.hinted[p.Name]
	b.hinted[p.Name] = true
	b.mu.Unlock()
	if !seen {
		b.logger.Warn("bluetooth: the system's Bluetooth service dropped the link to "+p.Name+" because the two devices aren't paired; "+
			"pair them once (on either device: bluetoothctl pair "+p.Addr+") and Ratlines will use the paired link",
			"peer", p.Name, "addr", p.Addr)
	}
}

func (b *BTSync) dial(ctx context.Context, p BTPeer) error {
	if !b.claim(p.ID) {
		return nil
	}
	defer b.release(p.ID)
	dctx, cancel := context.WithTimeout(ctx, btDialTimeout)
	raw, err := b.radio.Dial(dctx, p.Addr)
	cancel()
	if err != nil {
		return err
	}
	defer raw.Close()
	_ = raw.SetDeadline(time.Now().Add(btSessionTime))
	sctx, cancel := context.WithTimeout(ctx, btSessionTime)
	defer cancel()
	conn, err := b.secure.SecureOutbound(sctx, raw, p.ID)
	if err != nil {
		return fmt.Errorf("handshake: %w", err)
	}
	return b.session(ctx, conn, true)
}

func (b *BTSync) accept(ctx context.Context, l net.Listener) {
	for {
		raw, err := l.Accept()
		if err != nil {
			if ctx.Err() == nil && !errors.Is(err, net.ErrClosed) {
				b.logger.Warn("bluetooth: accept failed", "err", err)
				time.Sleep(time.Second)
				continue
			}
			return
		}
		go func() {
			defer raw.Close()
			_ = raw.SetDeadline(time.Now().Add(btSessionTime))
			sctx, cancel := context.WithTimeout(ctx, btSessionTime)
			defer cancel()
			conn, err := b.secure.SecureInbound(sctx, raw, "")
			if err != nil {
				b.logger.Debug("bluetooth: handshake failed", "from", raw.RemoteAddr(), "err", err)
				return
			}
			if !b.claim(conn.RemotePeer()) {
				return // already syncing with them the other way
			}
			defer b.release(conn.RemotePeer())
			if err := b.session(ctx, conn, false); err != nil {
				b.logger.Debug("bluetooth: sync failed", "from", raw.RemoteAddr(), "err", err)
			}
		}()
	}
}

func (b *BTSync) claim(id peer.ID) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.busy[id] {
		return false
	}
	b.busy[id] = true
	return true
}

func (b *BTSync) release(id peer.ID) {
	b.mu.Lock()
	delete(b.busy, id)
	b.mu.Unlock()
}

// session is steps 2–4. The initiator writes first at every step.
func (b *BTSync) session(ctx context.Context, conn sec.SecureConn, initiator bool) error {
	remote := conn.RemotePeer()
	enc, dec := json.NewEncoder(conn), json.NewDecoder(io.LimitReader(conn, btMaxBytes))

	var theirs btHello
	if err := step(enc, dec, initiator, b.hello(remote), &theirs); err != nil {
		return err
	}
	if err := b.verifyHello(theirs, remote); err != nil {
		b.logger.Warn("bluetooth: turned away a peer", "peer", theirs.Cert.Name, "err", err)
		return err
	}
	hold := theirs.Hold && b.hello(remote).Hold

	// Round after round over the same link while it's held: an open
	// connection is what keeps systems that switch idle Bluetooth off
	// (GrapheneOS's timeout) from doing so, and syncs keep flowing.
	for rounds := 0; ; rounds++ {
		_ = conn.SetDeadline(time.Now().Add(btSessionTime))
		if err := b.syncRound(ctx, enc, dec, initiator, theirs, rounds == 0); err != nil {
			return err
		}
		if !hold {
			return nil
		}
		_ = conn.SetDeadline(time.Now().Add(b.interval + btSessionTime))
		var again bool
		if initiator {
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(b.interval):
			}
			// Let go once the peer is reachable over IP, or was cut off.
			again = b.node.Host().Network().Connectedness(remote) != network.Connected && !b.g.IsCutOff(theirs.Cert.PublicKey)
			if err := enc.Encode(again); err != nil {
				return err
			}
		} else if err := dec.Decode(&again); err != nil {
			return err
		}
		if !again {
			return nil
		}
	}
}

// syncRound is one sync over an open session: records, then chat.
func (b *BTSync) syncRound(ctx context.Context, enc *json.Encoder, dec *json.Decoder, initiator bool, theirs btHello, first bool) error {
	name := theirs.Cert.Name
	var digest map[string]int64
	if err := step(enc, dec, initiator, b.g.Digest(), &digest); err != nil {
		return err
	}
	var recv []json.RawMessage
	send := b.g.NewerThan(digest)
	out := make([]json.RawMessage, len(send))
	for i, r := range send {
		out[i] = r
	}
	if err := step(enc, dec, initiator, out, &recv); err != nil {
		return err
	}
	fresh := 0
	for _, raw := range recv {
		if b.g.ingest(raw, "bluetooth:"+name, true) {
			fresh++
			// Bridge: the rest of the network may not be able to hear this
			// device any other way.
			if len(b.node.Peers()) > 0 {
				if err := b.g.Forward(ctx, raw); err != nil {
					b.logger.Debug("bluetooth: forward failed", "err", err)
				}
			}
		}
	}

	chatErr := error(nil)
	if b.chat != nil && theirs.Chat {
		chatErr = b.chat.exchangeWith(enc, dec, theirs.Cert, initiator)
	}

	b.mu.Lock()
	b.last[name] = time.Now()
	b.mu.Unlock()
	if fresh > 0 || first {
		b.logger.Info("bluetooth sync", "peer", name, "sent", len(send), "received", len(recv), "new", fresh)
	} else {
		b.logger.Debug("bluetooth sync", "peer", name, "sent", len(send), "received", len(recv))
	}
	return chatErr
}

type btHello struct {
	Cert cert.Certificate `json:"cert"`
	From string           `json:"from"`
	To   string           `json:"to"`
	At   int64            `json:"at"`
	Chat bool             `json:"chat,omitempty"`
	// Hold: keep the link open and sync again over it, round after round.
	Hold bool   `json:"hold,omitempty"`
	Sig  string `json:"sig"`
}

func btHelloBytes(from, to string, at int64) []byte {
	return []byte(fmt.Sprintf("ratlines-bt-hello-v1\n%s\n%s\n%d", from, to, at))
}

func (b *BTSync) hello(to peer.ID) btHello {
	from, at := b.node.ID().String(), time.Now().Unix()
	sig := ed25519.Sign(b.g.signer.Private, btHelloBytes(from, to.String(), at))
	return btHello{Cert: b.g.deviceCert, From: from, To: to.String(), At: at, Chat: b.chat != nil, Hold: true, Sig: hex.EncodeToString(sig)}
}

func (b *BTSync) verifyHello(h btHello, remote peer.ID) error {
	if err := h.Cert.Verify(b.g.anchors); err != nil {
		return err
	}
	if h.From != remote.String() || h.To != b.node.ID().String() {
		return errors.New("hello is for a different connection")
	}
	if d := time.Since(time.Unix(h.At, 0)); d > btHelloSkew || d < -btHelloSkew {
		return errors.New("hello timestamp outside the allowed clock skew")
	}
	pub, err := cert.ParsePublicKey(h.Cert.SigningKey)
	if err != nil {
		return err
	}
	sig, err := hex.DecodeString(h.Sig)
	if err != nil || !ed25519.Verify(pub, btHelloBytes(h.From, h.To, h.At), sig) {
		return errors.New("hello signature invalid")
	}
	if b.g.IsCutOff(h.Cert.PublicKey) {
		return fmt.Errorf("device %q is revoked or quarantined", h.Cert.Name)
	}
	if h.Cert.Name == b.g.deviceCert.Name {
		return errors.New("peer claims to be this device")
	}
	return nil
}
