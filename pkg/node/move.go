package node

import (
	"net"
	"time"

	"github.com/I232826/Ratlines/pkg/mesh"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

// A peer that came back from a move is left where it is for a while: a
// little at first (it may have called in from there at the same moment),
// longer each time (it isn't reached on the common network: a firewall).
const (
	moveFirst = 30 * time.Second
	moveLast  = 10 * time.Minute
)

// keepMoves lets a peer be moved to the common network, and again only
// after a while.
func (n *Node) keepMoves(peers []mesh.Peer) {
	cur, err := n.wg.Peers(n.cfg.InterfaceName)
	if err != nil {
		return
	}
	at := map[wgtypes.Key]string{}
	for _, p := range cur {
		if p.Endpoint != nil {
			at[p.PublicKey] = p.Endpoint.String()
		}
	}
	if n.moved == nil {
		n.moved = map[wgtypes.Key]moved{}
	}
	now := time.Now()
	for i := range peers {
		p := &peers[i]
		if !p.Move {
			continue
		}
		to := p.Endpoint.String()
		last := n.moved[p.PublicKey]
		if last.to != to {
			last = moved{to: to, wait: moveFirst / 2}
		}
		if at[p.PublicKey] == to || now.Sub(last.at) < last.wait {
			if at[p.PublicKey] == to && now.Sub(last.at) > 2*moveLast {
				delete(n.moved, p.PublicKey) // it stays there
			}
			p.Move = false
			continue
		}
		n.moved[p.PublicKey] = moved{to, now, min(2*last.wait, moveLast)}
		n.logger.Info("a peer is on this device's own network: going there", "endpoint", to)
	}
}

// callMoved sends each moved peer something at once (n says where its
// address is here): from what comes, the other side learns the new path.
// Until then its own next packet, over the old one, would bring the tunnel
// back.
func (n *Node) callMoved(peers []mesh.Peer) {
	for _, p := range peers {
		if !p.Move || len(p.AllowedIPs) == 0 {
			continue
		}
		to := n.ToLocal(p.AllowedIPs[0].IP.String())
		go func() {
			for i := 0; i < 5; i++ {
				if c, err := net.Dial("udp", net.JoinHostPort(to, "9")); err == nil { // discard
					c.Write([]byte{0})
					c.Close()
				}
				time.Sleep(200 * time.Millisecond)
			}
		}()
	}
}

type moved struct {
	to   string
	at   time.Time
	wait time.Duration // until it's tried again
}
