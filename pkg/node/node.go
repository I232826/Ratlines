package node

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"sync"
	"time"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"

	"ratlines/pkg/coord"
	"ratlines/pkg/identity"
	"ratlines/pkg/mesh"
)

// Config is the local configuration of this node.
type Config struct {
	// DeviceName identifies this device in the network state.
	DeviceName string
	// InterfaceName is the WireGuard interface to manage.
	InterfaceName string
	// ListenPort is the UDP port WireGuard listens on.
	ListenPort int
	// MeshCIDR is the prefix length used when assigning this device's
	// mesh address to the interface, e.g. 24 for 10.44.0.2/24.
	MeshCIDR int
	// AdvertiseEndpoint is the host:port other nodes should use to
	// reach this one. Set explicitly for nodes with a stable address;
	// once the p2p layer lands, NAT-bound nodes will discover this
	// instead of relying on configuration.
	AdvertiseEndpoint string
	// SyncInterval is how often to re-fetch network state.
	SyncInterval time.Duration
}

// Announcer is an optional Source capability: a coordination backend
// that can accept this node's current endpoint.
type Announcer interface {
	Announce(ctx context.Context, a coord.Announcement) error
}

// Node is the running agent.
type Node struct {
	cfg    Config
	id     *identity.Identity
	src    coord.Source
	link   *mesh.Link
	filter *mesh.Filter
	wg     mesh.Configurator
	logger *slog.Logger

	resolver *endpointResolver

	// Relay fallback, optional (see SetRelay).
	relay      relayer
	relayState *relayState

	peerMu   sync.RWMutex
	peerKeys map[wgtypes.Key]bool // peers as of the last applied sync
}

// IsPeer reports whether k was one of this node's WireGuard peers at the
// last sync. The relay forwarder uses it to drop packets from strangers.
func (n *Node) IsPeer(k wgtypes.Key) bool {
	n.peerMu.RLock()
	defer n.peerMu.RUnlock()
	return n.peerKeys[k]
}

// SetRelay enables relay fallback: peers that don't complete a handshake
// on their direct path within RelayAfter are routed through r.
func (n *Node) SetRelay(r relayer) {
	n.relay = r
	n.relayState = newRelayState()
}

// New constructs a Node. The caller owns closing it via Close.
func New(cfg Config, id *identity.Identity, src coord.Source, link *mesh.Link, wg mesh.Configurator, logger *slog.Logger) *Node {
	if cfg.SyncInterval <= 0 {
		cfg.SyncInterval = 15 * time.Second
	}
	if cfg.MeshCIDR == 0 {
		cfg.MeshCIDR = 24
	}
	if logger == nil {
		logger = slog.Default()
	}
	return &Node{cfg: cfg, id: id, src: src, link: link, filter: mesh.NewFilter(cfg.InterfaceName), wg: wg, logger: logger, resolver: newEndpointResolver()}
}

// Run brings the interface up, performs an initial sync, then re-syncs
// on an interval until ctx is cancelled.
func (n *Node) Run(ctx context.Context) error {
	if err := n.bringUp(ctx); err != nil {
		return err
	}

	if err := n.Sync(ctx); err != nil {
		// A failed first sync is not fatal — the coordinator may not be
		// up yet, and the retry loop will keep trying.
		n.logger.Warn("initial sync failed", "err", err)
	}

	ticker := time.NewTicker(n.cfg.SyncInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-ticker.C:
			if err := n.Sync(ctx); err != nil {
				n.logger.Warn("sync failed", "err", err)
			}
		}
	}
}

// bringUp creates the interface and assigns this device's mesh address.
func (n *Node) bringUp(ctx context.Context) error {
	state, err := n.src.Fetch(ctx)
	if err != nil {
		return fmt.Errorf("node: cannot determine mesh address without network state: %w", err)
	}
	me, ok := state.Device(n.cfg.DeviceName)
	if !ok {
		return fmt.Errorf("node: this device (%q) is not enrolled in the network", n.cfg.DeviceName)
	}

	addr := fmt.Sprintf("%s/%d", me.MeshIP, n.cfg.MeshCIDR)
	if err := n.link.Ensure(addr); err != nil {
		return err
	}
	impl := "kernel"
	if n.link.Userspace() {
		impl = "wireguard-go"
	}
	n.logger.Info("interface up", "iface", n.link.Name(), "addr", addr, "wireguard", impl)
	return nil
}

// Sync fetches current network state and reprograms WireGuard to match.
func (n *Node) Sync(ctx context.Context) error {
	localNets := localPrefixes(n.cfg.InterfaceName)
	if a, ok := n.src.(Announcer); ok {
		err := a.Announce(ctx, coord.Announcement{
			Name:           n.cfg.DeviceName,
			PublicKey:      n.id.PublicKey.String(),
			Endpoint:       n.endpoint(),
			ListenPort:     n.cfg.ListenPort,
			LocalEndpoints: localEndpoints(localNets, n.cfg.ListenPort),
		})
		if err != nil {
			n.logger.Warn("announce failed", "err", err)
		}
	}

	state, err := n.src.Fetch(ctx)
	if err != nil {
		return err
	}

	// First pass collects the endpoints of the peers we'll actually
	// have; they are then resolved concurrently with a timeout each, so
	// one peer's broken DNS name neither stalls nor fails the sync.
	var wanted []string
	if _, err := BuildPeers(state, n.cfg.DeviceName, PeerOptions{
		LocalNets: localNets,
		Resolve: func(ep string) *net.UDPAddr {
			wanted = append(wanted, ep)
			return nil
		},
	}); err != nil {
		if errors.Is(err, ErrCutOff) {
			// Don't keep stale tunnels to peers that have already
			// dropped us: clear them, then report why.
			if clearErr := n.wg.Apply(mesh.DeviceConfig{
				InterfaceName: n.cfg.InterfaceName,
				PrivateKey:    n.id.PrivateKey,
				ListenPort:    n.cfg.ListenPort,
			}); clearErr != nil {
				n.logger.Warn("could not clear peers", "err", clearErr)
			}
		}
		return err
	}
	resolved, failed := n.resolver.ResolveAll(ctx, wanted)
	if len(failed) > 0 {
		n.logger.Warn("could not resolve peer endpoints; those peers can still dial in", "endpoints", failed)
	}
	peers, err := BuildPeers(state, n.cfg.DeviceName, PeerOptions{
		LocalNets: localNets,
		Resolve:   func(ep string) *net.UDPAddr { return resolved[ep] },
	})
	if err != nil {
		return err
	}

	if n.relay != nil {
		if cur, err := n.wg.Peers(n.cfg.InterfaceName); err == nil {
			before := n.relayState.count()
			peers = n.relayState.plan(peers, cur, time.Now(), n.relay)
			if after := n.relayState.count(); after != before {
				n.logger.Info("relay fallback", "relayed_peers", after)
			}
		}
	}

	err = n.wg.Apply(mesh.DeviceConfig{
		InterfaceName: n.cfg.InterfaceName,
		PrivateKey:    n.id.PrivateKey,
		ListenPort:    n.cfg.ListenPort,
		Peers:         peers,
	})
	if err != nil {
		return err
	}
	keys := make(map[wgtypes.Key]bool, len(peers))
	for _, p := range peers {
		keys[p.PublicKey] = true
	}
	n.peerMu.Lock()
	n.peerKeys = keys
	n.peerMu.Unlock()

	allowed := AllowedSources(state, n.cfg.DeviceName)
	if err := n.filter.Apply(allowed); err != nil {
		n.logger.Warn("packet filter failed — directionality not enforced", "err", err)
	}

	n.logger.Info("synced", "peers", len(peers), "allowed_sources", len(allowed))
	return nil
}

// endpoint is an explicit address other nodes should use to reach this
// one (-advertise). When empty, the coordinator records the source IP it
// sees this node's announcement come from, plus the announced listen
// port — this node's public endpoint behind a port-preserving NAT.
func (n *Node) endpoint() string {
	if n.cfg.AdvertiseEndpoint != "" {
		return n.cfg.AdvertiseEndpoint
	}
	return ""
}

// Close releases resources. It does not delete a kernel interface, so a
// restarting agent does not tear down established tunnels. A userspace
// (wireguard-go) interface lives in this process and goes away with it.
func (n *Node) Close() error {
	_ = n.filter.Delete()
	err := n.wg.Close()
	n.link.Close()
	return err
}
