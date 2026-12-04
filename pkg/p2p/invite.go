package p2p

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"time"

	"github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/libp2p/go-libp2p/core/protocol"
	"github.com/libp2p/go-libp2p/p2p/net/swarm"
	ma "github.com/multiformats/go-multiaddr"

	"github.com/I232826/Ratlines/pkg/cert"
	"github.com/I232826/Ratlines/pkg/coord"
)

// Invites without a coordinator: a friend's new device, given the network
// key in the invite, joins the private libp2p network and asks one of the
// inviter's devices directly. Any of them may answer (they all carry the
// inviter's identity and the invite); the answer is an owner certificate
// for the key the friend's device made, authenticated with the invite's
// secret (pkg/pair).

const inviteProtocol = protocol.ID("/ratlines/invite/1.0.0")

// InviteRequest is a friend's device taking an invite (ID: the hash of
// its secret).
type InviteRequest struct {
	ID   string         `json:"id"`
	Join coord.PairJoin `json:"join"`
}

// InviteAnswer is the inviter's device's answer.
type InviteAnswer struct {
	OwnerCert *cert.OwnerCert `json:"owner_cert,omitempty"`
	MAC       string          `json:"mac,omitempty"`
	// MeshIP is a free address in the network, as the answering device
	// sees it (nobody hands them out without a coordinator).
	MeshIP string `json:"mesh_ip,omitempty"`
	// Identity: adding one of the owner's own devices, their identity
	// sealed to it, with the roles the owner gave it.
	Identity []byte   `json:"identity,omitempty"`
	Roles    []string `json:"roles,omitempty"`
	// Cert: a mobile device's certificate, made by the answering device
	// (mobile devices get no owner key to make it themselves).
	Cert  *cert.Certificate `json:"cert,omitempty"`
	Error string            `json:"error,omitempty"`
}

// ErrInviteWaiting: the owner hasn't confirmed the new device yet; ask
// again.
const ErrInviteWaiting = "waiting for you to confirm on your other device"

// HandleInvites answers invites with fn.
func (n *Node) HandleInvites(fn func(InviteRequest) InviteAnswer) {
	n.host.SetStreamHandler(inviteProtocol, func(s network.Stream) {
		defer s.Close()
		s.SetDeadline(time.Now().Add(30 * time.Second))
		var req InviteRequest
		if err := json.NewDecoder(io.LimitReader(s, 16384)).Decode(&req); err != nil {
			return
		}
		json.NewEncoder(s).Encode(fn(req))
	})
}

// TakeInvite asks the inviter's devices at addrs, all at once; the first
// that knows the invite answers.
func TakeInvite(ctx context.Context, n *Node, addrs []string, req InviteRequest) (InviteAnswer, error) {
	var known peer.ID
	return AskInviter(ctx, n, addrs, req, &known)
}

// AskInviter is TakeInvite that remembers who answered: with *known set,
// only that device is asked (asking again while the owner confirms is
// then quick); it's set to the device that knew the invite, or cleared
// when none did.
func AskInviter(ctx context.Context, n *Node, addrs []string, req InviteRequest, known *peer.ID) (InviteAnswer, error) {
	var lastErr error = errors.New("none of the inviter's devices could be reached")
	// One device has many addresses (LAN, public, IPv6, container
	// bridges): dial each device with all of them at once, or a dead one
	// first puts it in dial backoff and the good ones are never tried.
	var ms []ma.Multiaddr
	for _, a := range addrs {
		if m, err := ma.NewMultiaddr(a); err == nil {
			ms = append(ms, m)
		}
	}
	infos, err := peer.AddrInfosFromP2pAddrs(ms...)
	if err != nil {
		return InviteAnswer{}, err
	}
	if *known != "" {
		for _, info := range infos {
			if info.ID == *known {
				infos = []peer.AddrInfo{info}
				break
			}
		}
	}
	// All at once: devices that are off don't hold up the one that's on.
	type result struct {
		id  peer.ID
		ans InviteAnswer
		err error
	}
	cctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	results := make(chan result, len(infos))
	for _, info := range infos {
		if sw, ok := n.host.Network().(*swarm.Swarm); ok {
			sw.Backoff().Clear(info.ID)
		}
		go func() {
			ans, err := askInvite(cctx, n, info, req)
			results <- result{info.ID, ans, err}
		}()
	}
	for range infos {
		r := <-results
		switch {
		case r.err != nil:
			lastErr = r.err
			continue
		case r.ans.Error == ErrInviteUnknown:
			lastErr = errors.New(r.ans.Error)
			continue // not one of the inviter's devices
		}
		*known = r.id
		if r.ans.Error != "" {
			return r.ans, errors.New(r.ans.Error)
		}
		return r.ans, nil
	}
	*known = ""
	return InviteAnswer{}, lastErr
}

// ErrInviteUnknown: the device asked knows no such invite.
const ErrInviteUnknown = "no such invite here"

func askInvite(ctx context.Context, n *Node, info peer.AddrInfo, req InviteRequest) (InviteAnswer, error) {
	if err := n.host.Connect(ctx, info); err != nil {
		return InviteAnswer{}, fmt.Errorf("connect %s: %w", info.ID.ShortString(), err)
	}
	s, err := n.host.NewStream(ctx, info.ID, inviteProtocol)
	if err != nil {
		return InviteAnswer{}, err
	}
	defer s.Close()
	if d, ok := ctx.Deadline(); ok {
		s.SetDeadline(d)
	}
	if err := json.NewEncoder(s).Encode(req); err != nil {
		return InviteAnswer{}, err
	}
	s.CloseWrite()
	var ans InviteAnswer
	if err := json.NewDecoder(io.LimitReader(s, 1<<16)).Decode(&ans); err != nil {
		return InviteAnswer{}, err
	}
	return ans, nil
}

// OwnerAddrs are the libp2p addresses of owner's devices, as their
// records give them.
func (g *Gossip) OwnerAddrs(owner string) []string {
	g.mu.RLock()
	defer g.mu.RUnlock()
	var out []string
	if g.deviceCert.Owner == owner { // this device itself, first
		out = append(out, g.node.Addrs()...)
	}
	for name, rec := range g.records {
		if name == g.self.Name {
			continue
		}
		if g.certOwners[name].ID == owner && !g.revoked.IsRevoked(rec.PublicKey) {
			out = append(out, rec.P2PAddrs...)
		}
	}
	return out
}
