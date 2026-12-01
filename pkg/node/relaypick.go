package node

import (
	"net"
	"time"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"

	"github.com/I232826/Ratlines/pkg/mesh"
)

// RelayAfter is how long a peer may go without a handshake on its direct
// path before its traffic is moved to the relay.
var RelayAfter = 25 * time.Second

// relayer is what relay fallback needs from relay.Forwarder.
type relayer interface {
	Endpoint(peer wgtypes.Key) (*net.UDPAddr, error)
	IsRelayEndpoint(addr *net.UDPAddr) bool
}

// relayState tracks which peers go through the relay.
//
// A peer is tried directly first. If no handshake happens within
// RelayAfter, it moves to the relay and stays there — until WireGuard
// shows a live session over a direct address, which happens by itself if
// the other side manages to reach us directly (WireGuard follows where
// authenticated packets come from).
type relayState struct {
	relayed map[wgtypes.Key]bool
	waiting map[wgtypes.Key]time.Time // since when a peer has had no handshake
}

func newRelayState() *relayState {
	return &relayState{relayed: map[wgtypes.Key]bool{}, waiting: map[wgtypes.Key]time.Time{}}
}

// plan rewrites the endpoints of peers that should go through the relay.
// cur is what WireGuard currently reports.
func (st *relayState) plan(peers []mesh.Peer, cur []wgtypes.Peer, now time.Time, r relayer) []mesh.Peer {
	byKey := make(map[wgtypes.Key]wgtypes.Peer, len(cur))
	for _, p := range cur {
		byKey[p.PublicKey] = p
	}
	want := make(map[wgtypes.Key]bool, len(peers))

	for i, p := range peers {
		k := p.PublicKey
		if p.DialIn {
			continue // it dials in; there's no one to relay to
		}
		want[k] = true
		c, exists := byKey[k]
		live := exists && !c.LastHandshakeTime.IsZero() && now.Sub(c.LastHandshakeTime) < mesh.LiveSessionWindow

		if st.relayed[k] {
			if live && c.Endpoint != nil && !r.IsRelayEndpoint(c.Endpoint) {
				// The peer reached us directly: WireGuard roamed off the
				// relay on its own. Go direct again.
				delete(st.relayed, k)
				delete(st.waiting, k)
				continue
			}
			if ep, err := r.Endpoint(k); err == nil {
				peers[i].Endpoint = ep
			}
			continue
		}
		if live {
			delete(st.waiting, k)
			continue
		}
		since, ok := st.waiting[k]
		if !ok {
			st.waiting[k] = now
			continue
		}
		if now.Sub(since) >= RelayAfter {
			if ep, err := r.Endpoint(k); err == nil {
				st.relayed[k] = true
				peers[i].Endpoint = ep
			}
		}
	}
	for k := range st.relayed {
		if !want[k] {
			delete(st.relayed, k)
		}
	}
	for k := range st.waiting {
		if !want[k] {
			delete(st.waiting, k)
		}
	}
	return peers
}

// Relayed reports how many peers currently go through the relay.
func (st *relayState) count() int { return len(st.relayed) }
