package p2p

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"time"

	"github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/go-libp2p/core/peer"
	ma "github.com/multiformats/go-multiaddr"
	manet "github.com/multiformats/go-multiaddr/net"
)

// Known peers: every network member this node has learned an address
// for (from verified gossip records), kept in the state dir and redialed
// on start and whenever the connection drops. Without this a node only
// knows its bootstrap peers, so losing the bootstrap node would split
// the network even though every other member is still up.
const (
	knownPeersFile      = "known-peers.json"
	maxKnownPeers       = 256
	maxAddrsPerPeer     = 8
	reconnectInterval   = 20 * time.Second
	reconnectDialTimout = 10 * time.Second
)

type peerBook struct {
	path string

	mu    sync.Mutex
	peers map[peer.ID][]string // full multiaddrs including /p2p/ID
}

func loadPeerBook(stateDir string) *peerBook {
	b := &peerBook{peers: map[peer.ID][]string{}}
	if stateDir == "" {
		return b
	}
	b.path = filepath.Join(stateDir, knownPeersFile)
	raw, err := os.ReadFile(b.path)
	if err != nil {
		return b
	}
	var saved map[string][]string
	if json.Unmarshal(raw, &saved) != nil {
		return b
	}
	for id, addrs := range saved {
		if pid, err := peer.Decode(id); err == nil {
			b.peers[pid] = addrs
		}
	}
	return b
}

func (b *peerBook) save() {
	if b.path == "" {
		return
	}
	out := map[string][]string{}
	for id, addrs := range b.peers {
		out[id.String()] = addrs
	}
	raw, err := json.Marshal(out)
	if err != nil {
		return
	}
	tmp := b.path + ".tmp"
	if os.WriteFile(tmp, raw, 0o600) == nil {
		_ = os.Rename(tmp, b.path)
	}
}

// Remember records a member's dialable addresses (full multiaddrs with
// /p2p/ID). Loopback and unspecified addresses are dropped: they would
// only ever reach this machine. Safe to call with untrusted-but-verified
// input — dialing a wrong address just fails, and the private-network
// key keeps non-members out anyway.
func (n *Node) Remember(addrs []string) {
	byPeer := map[peer.ID][]string{}
	for _, s := range addrs {
		m, err := ma.NewMultiaddr(s)
		if err != nil {
			continue
		}
		info, err := peer.AddrInfoFromP2pAddr(m)
		if err != nil || info.ID == n.host.ID() || len(info.Addrs) == 0 {
			continue
		}
		if manet.IsIPLoopback(info.Addrs[0]) || manet.IsIPUnspecified(info.Addrs[0]) || onMesh(info.Addrs[0]) {
			continue
		}
		if len(byPeer[info.ID]) < maxAddrsPerPeer {
			byPeer[info.ID] = append(byPeer[info.ID], s)
		}
	}
	if len(byPeer) == 0 {
		return
	}

	b := n.book
	b.mu.Lock()
	changed := false
	for id, list := range byPeer {
		sort.Strings(list)
		old, known := b.peers[id]
		if !known && len(b.peers) >= maxKnownPeers {
			continue
		}
		if !equalStrings(old, list) {
			b.peers[id] = list
			changed = true
		}
	}
	if changed {
		b.save()
	}
	b.mu.Unlock()
}

// KnownPeers returns the peers this node remembers.
func (n *Node) KnownPeers() []peer.ID {
	n.book.mu.Lock()
	defer n.book.mu.Unlock()
	out := make([]peer.ID, 0, len(n.book.peers))
	for id := range n.book.peers {
		out = append(out, id)
	}
	return out
}

// reconnectLoop keeps a direct connection to every remembered member.
func (n *Node) reconnectLoop(ctx context.Context) {
	t := time.NewTicker(reconnectInterval)
	defer t.Stop()
	for {
		n.dialKnown(ctx)
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

func (n *Node) dialKnown(ctx context.Context) {
	n.book.mu.Lock()
	var todo []peer.AddrInfo
	for id, addrs := range n.book.peers {
		if n.host.Network().Connectedness(id) == network.Connected {
			continue
		}
		info := peer.AddrInfo{ID: id}
		for _, s := range addrs {
			if m, err := ma.NewMultiaddr(s); err == nil {
				if ai, err := peer.AddrInfoFromP2pAddr(m); err == nil {
					info.Addrs = append(info.Addrs, ai.Addrs...)
				}
			}
		}
		todo = append(todo, info)
	}
	n.book.mu.Unlock()

	for _, info := range todo {
		go func(info peer.AddrInfo) {
			dctx, cancel := context.WithTimeout(ctx, reconnectDialTimout)
			defer cancel()
			if err := n.host.Connect(dctx, info); err == nil {
				n.logger.Debug("reconnected to known peer", "peer", info.ID.String())
			}
		}(info)
	}
}

// reconnectAll drops every connection and dials the bootstrap peers and
// the remembered members again.
func (n *Node) reconnectAll(ctx context.Context) {
	for _, id := range n.host.Network().Peers() {
		_ = n.host.Network().ClosePeer(id)
	}
	n.connectBootstrap(ctx, n.bootstrap)
	n.dialKnown(ctx)
}

func equalStrings(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}
