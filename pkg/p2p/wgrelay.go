package p2p

import (
	"context"
	"errors"
	"sync"
	"time"

	"github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/libp2p/go-libp2p/core/protocol"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"

	"github.com/I232826/ratlines/pkg/coord"
	"github.com/I232826/ratlines/pkg/relay"
)

// WireGuard over libp2p: the decentralized relay fallback.
//
// When two devices can't reach each other's WireGuard port directly,
// their packets ride libp2p streams instead:
//
//   - directly, if the two have a libp2p connection (wgDirect);
//   - otherwise through an always-on node that advertises itself as a
//     relay (a DHT server) and is connected to both (wgVia → wgFrom).
//
// libp2p's own circuit relay isn't used: it caps relayed connections at
// 128 KiB and 2 minutes, fine for gossip but not for a tunnel.
//
// The sender of a direct packet is the libp2p peer ID, authenticated by
// libp2p's secure channel and mapped to a WireGuard key through signed
// gossip records. A packet delivered by a relay carries the original
// sender's key, which the relay — a certified member — vouches for; a
// lying relay could only misroute (WireGuard's own crypto is end to end,
// so it can't read or forge anything). Relays forward only between
// members whose roles give them a tunnel.
const (
	wgDirect = protocol.ID("/ratlines/wg/1.0.0")
	wgVia    = protocol.ID("/ratlines/wg-via/1.0.0")  // to a relay; frame key = destination
	wgFrom   = protocol.ID("/ratlines/wg-from/1.0.0") // from a relay; frame key = original sender
)

type wgRelay struct {
	g *Gossip

	mu      sync.Mutex
	recv    func(from wgtypes.Key, pkt []byte)
	streams map[streamKey]*wgStream
	closed  bool
}

type streamKey struct {
	peer  peer.ID
	proto protocol.ID
}

type wgStream struct {
	s  network.Stream
	mu sync.Mutex // serializes writes
}

// RelayTransport returns this node's WireGuard-over-libp2p transport.
func (g *Gossip) RelayTransport() relay.Transport {
	g.relayOnce.Do(func() {
		r := &wgRelay{g: g, streams: map[streamKey]*wgStream{}}
		h := g.node.Host()
		h.SetStreamHandler(wgDirect, r.handleDirect)
		h.SetStreamHandler(wgFrom, r.handleFrom)
		if g.self.Relay {
			h.SetStreamHandler(wgVia, r.handleVia)
		}
		g.wgRelay = r
	})
	return g.wgRelay
}

// --- record lookups

func (g *Gossip) peerFor(k wgtypes.Key) (peer.ID, bool) {
	g.mu.RLock()
	defer g.mu.RUnlock()
	for _, rec := range g.records {
		if rec.PublicKey == k.String() && rec.Name != g.self.Name {
			return peerIDOf(rec)
		}
	}
	return "", false
}

// member returns the current, not cut-off record behind a libp2p peer.
func (g *Gossip) member(id peer.ID) (Record, bool) {
	g.mu.RLock()
	defer g.mu.RUnlock()
	for _, rec := range g.records {
		if pid, ok := peerIDOf(rec); ok && pid == id && rec.Name != g.self.Name {
			return rec, !g.IsCutOff(rec.PublicKey)
		}
	}
	return Record{}, false
}

func (g *Gossip) keyFor(id peer.ID) (wgtypes.Key, bool) {
	rec, ok := g.member(id)
	if !ok {
		return wgtypes.Key{}, false
	}
	k, err := wgtypes.ParseKey(rec.PublicKey)
	return k, err == nil
}

// recordByKey returns the record for a WireGuard key, if current.
func (g *Gossip) recordByKey(k wgtypes.Key) (Record, bool) {
	g.mu.RLock()
	defer g.mu.RUnlock()
	for _, rec := range g.records {
		if rec.PublicKey == k.String() {
			return rec, !g.IsCutOff(rec.PublicKey)
		}
	}
	return Record{}, false
}

// relays returns the connected relay nodes.
func (g *Gossip) relays() []peer.ID {
	g.mu.RLock()
	defer g.mu.RUnlock()
	var out []peer.ID
	for _, rec := range g.records {
		if !rec.Relay || rec.Name == g.self.Name || g.IsCutOff(rec.PublicKey) {
			continue
		}
		if id, ok := peerIDOf(rec); ok && directlyConnected(g.node, id) {
			out = append(out, id)
		}
	}
	return out
}

func directlyConnected(n *Node, id peer.ID) bool {
	for _, c := range n.Host().Network().ConnsToPeer(id) {
		if !c.Stat().Limited {
			return true
		}
	}
	return false
}

// tunnelAllowed is the relay's forwarding rule, the same as for peers.
func (g *Gossip) tunnelAllowed(a, b Record) bool {
	g.mu.RLock()
	da, db := a.Device(), b.Device()
	da.Roles, db.Roles = g.certRoles[a.Name], g.certRoles[b.Name]
	policy := g.policy
	g.mu.RUnlock()
	return coord.CanShareTunnel(policy, da, db)
}

// --- sending

func (r *wgRelay) Send(to wgtypes.Key, pkt []byte) error {
	id, ok := r.g.peerFor(to)
	if !ok {
		return errors.New("p2p relay: no libp2p address known for that peer")
	}
	if directlyConnected(r.g.node, id) {
		return r.write(id, wgDirect, to, pkt)
	}
	var lastErr error = errors.New("p2p relay: no direct connection and no relay node connected")
	for _, rid := range r.g.relays() {
		if lastErr = r.write(rid, wgVia, to, pkt); lastErr == nil {
			return nil
		}
	}
	return lastErr
}

func (r *wgRelay) write(id peer.ID, proto protocol.ID, key wgtypes.Key, pkt []byte) error {
	st, err := r.stream(id, proto)
	if err != nil {
		return err
	}
	st.mu.Lock()
	err = relay.WriteFrame(st.s, key, pkt)
	st.mu.Unlock()
	if err != nil {
		r.drop(streamKey{id, proto}, st)
	}
	return err
}

func (r *wgRelay) stream(id peer.ID, proto protocol.ID) (*wgStream, error) {
	k := streamKey{id, proto}
	r.mu.Lock()
	if r.closed {
		r.mu.Unlock()
		return nil, errors.New("p2p relay: closed")
	}
	if st, ok := r.streams[k]; ok {
		r.mu.Unlock()
		return st, nil
	}
	r.mu.Unlock()

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	s, err := r.g.node.Host().NewStream(ctx, id, proto)
	if err != nil {
		return nil, err
	}
	st := &wgStream{s: s}
	r.mu.Lock()
	if old, ok := r.streams[k]; ok {
		r.mu.Unlock()
		s.Reset()
		return old, nil
	}
	r.streams[k] = st
	r.mu.Unlock()
	if proto == wgDirect {
		go r.readLoop(k, st, r.directSender(id)) // a direct stream carries replies too
	} else {
		go func() { // outbound-only: just notice when it closes
			_, _ = st.s.Read(make([]byte, 1))
			r.drop(k, st)
		}()
	}
	return st, nil
}

// --- receiving

// directSender: on a direct stream the sender is the stream's peer.
func (r *wgRelay) directSender(id peer.ID) func(wgtypes.Key) (wgtypes.Key, bool) {
	return func(wgtypes.Key) (wgtypes.Key, bool) { return r.g.keyFor(id) }
}

func (r *wgRelay) handleDirect(s network.Stream) {
	id := s.Conn().RemotePeer()
	if _, ok := r.g.keyFor(id); !ok {
		s.Reset() // not a known, current member
		return
	}
	k := streamKey{id, wgDirect}
	st := &wgStream{s: s}
	r.mu.Lock()
	if old, ok := r.streams[k]; ok {
		old.s.Reset()
	}
	r.streams[k] = st
	r.mu.Unlock()
	r.readLoop(k, st, r.directSender(id))
}

// handleFrom accepts packets a relay forwards; the frame names the
// original sender, which must be a current member.
func (r *wgRelay) handleFrom(s network.Stream) {
	if _, ok := r.g.member(s.Conn().RemotePeer()); !ok {
		s.Reset()
		return
	}
	defer s.Reset()
	for {
		from, pkt, err := relay.ReadFrame(s)
		if err != nil {
			return
		}
		if _, ok := r.g.recordByKey(from); !ok {
			continue
		}
		r.deliver(from, pkt)
	}
}

// handleVia runs on relay nodes: forward each frame to its destination.
func (r *wgRelay) handleVia(s network.Stream) {
	src, ok := r.g.member(s.Conn().RemotePeer())
	if !ok {
		s.Reset()
		return
	}
	srcKey, err := wgtypes.ParseKey(src.PublicKey)
	if err != nil {
		s.Reset()
		return
	}
	defer s.Reset()
	for {
		to, pkt, err := relay.ReadFrame(s)
		if err != nil {
			return
		}
		dst, ok := r.g.recordByKey(to)
		if !ok || !r.g.tunnelAllowed(src, dst) {
			continue
		}
		did, ok := peerIDOf(dst)
		if !ok || !directlyConnected(r.g.node, did) {
			continue
		}
		_ = r.write(did, wgFrom, srcKey, pkt)
	}
}

func (r *wgRelay) readLoop(k streamKey, st *wgStream, sender func(wgtypes.Key) (wgtypes.Key, bool)) {
	defer r.drop(k, st)
	for {
		frameKey, pkt, err := relay.ReadFrame(st.s)
		if err != nil {
			return
		}
		from, ok := sender(frameKey)
		if !ok {
			return
		}
		r.deliver(from, pkt)
	}
}

func (r *wgRelay) deliver(from wgtypes.Key, pkt []byte) {
	r.mu.Lock()
	recv := r.recv
	r.mu.Unlock()
	if recv != nil {
		recv(from, pkt)
	}
}

func (r *wgRelay) drop(k streamKey, st *wgStream) {
	r.mu.Lock()
	if r.streams[k] == st {
		delete(r.streams, k)
	}
	r.mu.Unlock()
	st.s.Reset()
}

func (r *wgRelay) SetReceiver(f func(from wgtypes.Key, pkt []byte)) {
	r.mu.Lock()
	r.recv = f
	r.mu.Unlock()
}

func (r *wgRelay) Close() error {
	r.mu.Lock()
	r.closed = true
	for k, st := range r.streams {
		st.s.Reset()
		delete(r.streams, k)
	}
	r.mu.Unlock()
	return nil
}
