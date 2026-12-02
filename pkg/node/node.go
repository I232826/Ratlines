package node

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"

	"github.com/I232826/Ratlines/pkg/coord"
	"github.com/I232826/Ratlines/pkg/energy"
	"github.com/I232826/Ratlines/pkg/identity"
	"github.com/I232826/Ratlines/pkg/mesh"
	"github.com/I232826/Ratlines/pkg/roles"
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
	// Filter enforces role directionality on incoming mesh traffic. Nil
	// means iptables on InterfaceName (Linux); Android, with no iptables
	// for apps, passes a filter inside its TUN device.
	Filter PacketFilter
	// Gateway forwards to the things this device shares (netshare). Nil:
	// this device is never a gateway (Android, or the owner said no).
	Gateway ShareGateway
	// Exit is the exit share this device sends internet traffic through.
	Exit string
	// Upkeep, if set, gives this machine's current upkeep statement to
	// send with announcements.
	Upkeep func() *energy.Statement
	// Presence, if set, reports local input and the owner's offer when
	// this machine is an exclusive resource.
	Presence func() *coord.Presence
	// Offers, if set, is what this machine's owner offers from it and to
	// whom (announced; the gateway enforces this local copy only).
	Offers func() *coord.Offers
	// OnionKey, if set, is this device's onion relay key (announced).
	OnionKey func() string
	// Map gives this network its own local address range on this device
	// (it shares the device with another network using the same
	// addresses): the interface and everything the agent sees use the
	// local addresses, WireGuard the network's own.
	Map *mesh.NetMap
}

// ToLocal is ip as this device sees it (its network's local range).
func (n *Node) ToLocal(ip string) string {
	if n.cfg.Map == nil {
		return ip
	}
	if a, err := netip.ParseAddr(ip); err == nil {
		return n.cfg.Map.ToLocal(a).String()
	}
	return ip
}

// ToNet is a local address as the network knows it (to hand to others).
func (n *Node) ToNet(ip string) string {
	if n.cfg.Map == nil {
		return ip
	}
	if a, err := netip.ParseAddr(ip); err == nil {
		return n.cfg.Map.ToNet(a).String()
	}
	return ip
}

func (n *Node) localIPs(ips []net.IP) []net.IP {
	if n.cfg.Map == nil {
		return ips
	}
	out := make([]net.IP, len(ips))
	for i, ip := range ips {
		out[i] = net.ParseIP(n.ToLocal(ip.String()))
	}
	return out
}

// activityReporter is a gateway that knows when each user last moved
// traffic (mesh.Gateway).
type activityReporter interface {
	Activity() map[string]time.Time
}

// ShareGateway is the forwarding end of netshare (mesh.Gateway on Linux).
type ShareGateway interface {
	Apply(shares []roles.Netshare, users map[string][]net.IP) error
	Delete() error
}

// PacketFilter lets in mesh traffic only from the allowed sources, plus
// replies to connections this device opened.
type PacketFilter interface {
	Apply(allowed []net.IP) error
	Delete() error
}

// Announcer is an optional Source capability: a coordination backend
// that can accept this node's current endpoint.
type Announcer interface {
	Announce(ctx context.Context, a coord.Announcement) error
}

// Node is the running agent.
type Node struct {
	moved   map[wgtypes.Key]moved // keepMoves (under syncMu)
	beat    atomic.Int64          // unix nanos: the sync loop last came round
	started time.Time
	cfg     Config
	id      *identity.Identity
	src     coord.Source
	link    *mesh.Link
	filter  PacketFilter
	wg      mesh.Configurator
	logger  *slog.Logger

	resolver *endpointResolver

	// Relay fallback, optional (see SetRelay).
	relay      relayer
	relayState *relayState

	peerMu   sync.RWMutex
	peerKeys map[wgtypes.Key]bool // peers as of the last applied sync

	syncMu sync.Mutex // one sync at a time

	stMu     sync.RWMutex
	last     coord.Network // network state as of the last fetch
	lastSync time.Time     // last fully successful sync
	lastErr  string        // why the last sync failed, if it did
	meshIP   string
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
	var filter PacketFilter = cfg.Filter
	if filter == nil {
		filter = mesh.NewFilter(cfg.InterfaceName)
	}
	return &Node{started: time.Now(), cfg: cfg, id: id, src: src, link: link, filter: filter, wg: wg, logger: logger, resolver: newEndpointResolver()}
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
		n.setErr(err)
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
				n.setErr(err)
			}
			n.beat.Store(time.Now().UnixNano())
		}
	}
}

// Alive is when the sync loop last came round (whether the sync worked
// or not): a loop that stops coming round is stuck.
func (n *Node) Alive() time.Time {
	if b := n.beat.Load(); b != 0 {
		return time.Unix(0, b)
	}
	return n.started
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

	addr := fmt.Sprintf("%s/%d", n.ToLocal(me.MeshIP), n.cfg.MeshCIDR)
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
	n.syncMu.Lock()
	defer n.syncMu.Unlock()
	localNets := localPrefixes(n.cfg.InterfaceName)
	if a, ok := n.src.(Announcer); ok {
		err := a.Announce(ctx, coord.Announcement{
			Name:           n.cfg.DeviceName,
			PublicKey:      n.id.PublicKey.String(),
			Endpoint:       n.endpoint(),
			ListenPort:     n.cfg.ListenPort,
			LocalEndpoints: localEndpoints(localNets, n.cfg.ListenPort),
			Upkeep:         n.upkeep(),
			Presence:       n.presence(),
			Activity:       n.activity(),
			Offers:         n.offers(),
			OnionKey:       n.onionKey(),
		})
		if err != nil {
			n.logger.Warn("announce failed", "err", err)
		}
	}

	state, err := n.src.Fetch(ctx)
	if err != nil {
		return err
	}
	// This machine's own offers, grants and handouts are its decision,
	// whatever the fetched state says.
	state = n.localOffers(state)
	n.stMu.Lock()
	n.last = state
	n.stMu.Unlock()

	// First pass collects the endpoints of the peers we'll actually
	// have; they are then resolved concurrently with a timeout each, so
	// one peer's broken DNS name neither stalls nor fails the sync.
	var wanted []string
	if _, err := BuildPeers(state, n.cfg.DeviceName, PeerOptions{
		LocalNets: localNets,
		Exit:      n.cfg.Exit,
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
		Exit:      n.cfg.Exit,
		Resolve:   func(ep string) *net.UDPAddr { return resolved[ep] },
	})
	if err != nil {
		return err
	}

	n.keepMoves(peers)
	if n.relay != nil {
		if cur, err := n.wg.Peers(n.cfg.InterfaceName); err == nil {
			before := n.relayState.count()
			peers = n.relayState.plan(peers, cur, time.Now(), n.relay)
			if after := n.relayState.count(); after != before {
				n.logger.Info("relay fallback", "relayed_peers", after)
			}
		}
	}

	fwmark := 0
	if n.cfg.Exit != "" && n.link != nil && !n.link.External() {
		// Linux: mark WireGuard's packets so they bypass the exit route.
		// (Android: the app excludes itself from its VPN instead; apps
		// can't set marks.)
		fwmark = mesh.ExitMark
	}
	err = n.wg.Apply(mesh.DeviceConfig{
		InterfaceName: n.cfg.InterfaceName,
		PrivateKey:    n.id.PrivateKey,
		ListenPort:    n.cfg.ListenPort,
		Peers:         peers,
		FwMark:        fwmark,
	})
	if err != nil {
		return err
	}
	n.callMoved(peers)
	if n.cfg.Exit != "" && n.link != nil {
		if err := n.link.SetExit(true); err != nil {
			n.logger.Warn("exit routing failed", "err", err)
		}
	}
	keys := make(map[wgtypes.Key]bool, len(peers))
	for _, p := range peers {
		keys[p.PublicKey] = true
	}
	n.peerMu.Lock()
	n.peerKeys = keys
	n.peerMu.Unlock()

	allowed := n.localIPs(AllowedSources(state, n.cfg.DeviceName))
	if err := n.filter.Apply(allowed); err != nil {
		n.logger.Warn("packet filter failed — directionality not enforced", "err", err)
	}
	// Netshare: forward what this device shares; route what it uses.
	if n.cfg.Gateway != nil {
		shares, users := ShareUsers(n.localOffers(state), n.cfg.DeviceName)
		for k, v := range users {
			users[k] = n.localIPs(v)
		}
		if err := n.cfg.Gateway.Apply(shares, users); err != nil {
			n.logger.Warn("netshare gateway failed", "err", err)
		}
	}
	if n.link != nil {
		if err := n.link.SetRoutes(ShareRoutes(state, n.cfg.DeviceName)); err != nil {
			n.logger.Warn("netshare routes failed", "err", err)
		}
	}

	n.logger.Info("synced", "peers", len(peers), "allowed_sources", len(allowed))
	n.stMu.Lock()
	n.lastSync, n.lastErr = time.Now(), ""
	n.stMu.Unlock()
	return nil
}

func (n *Node) setErr(err error) {
	n.stMu.Lock()
	n.lastErr = err.Error()
	n.stMu.Unlock()
}

// PeerStatus is one WireGuard peer as this node sees it.
type PeerStatus struct {
	Name          string    `json:"name"`
	MeshIP        string    `json:"mesh_ip"`
	PublicKey     string    `json:"public_key"`
	Endpoint      string    `json:"endpoint,omitempty"`
	Relayed       bool      `json:"relayed"`
	LastHandshake time.Time `json:"last_handshake,omitzero"`
	Online        bool      `json:"online"`          // handshake within the live-session window
	Quiet         bool      `json:"quiet,omitempty"` // whether it's on isn't shown
	RxBytes       int64     `json:"rx_bytes"`
	TxBytes       int64     `json:"tx_bytes"`
}

// Status is a snapshot of this node for local UIs.
type Status struct {
	Name       string       `json:"name"`
	MeshIP     string       `json:"mesh_ip"`
	PublicKey  string       `json:"public_key"`
	Interface  string       `json:"interface"`
	WireGuard  string       `json:"wireguard"` // "kernel" or "wireguard-go"
	ListenPort int          `json:"listen_port"`
	Roles      []string     `json:"roles"`
	LastSync   time.Time    `json:"last_sync,omitzero"`
	LastError  string       `json:"last_error,omitempty"`
	CutOff     string       `json:"cut_off,omitempty"` // "revoked" or "quarantined"
	Peers      []PeerStatus `json:"peers"`
	// Profile is the network's settings in force (roles/profile.go).
	Profile roles.Features `json:"profile"`
}

// Status reports this node's current state: identity, sync health, and
// every WireGuard peer with its handshake and whether it's relayed.
func (n *Node) Status() Status {
	n.stMu.RLock()
	state, lastSync, lastErr := n.last, n.lastSync, n.lastErr
	n.stMu.RUnlock()

	st := Status{Name: n.cfg.DeviceName, PublicKey: n.id.PublicKey.String(), Interface: n.cfg.InterfaceName,
		ListenPort: n.cfg.ListenPort, LastSync: lastSync, LastError: lastErr, WireGuard: "kernel", Peers: []PeerStatus{}}
	if n.link != nil && n.link.Userspace() {
		st.WireGuard = "wireguard-go"
	}
	st.Profile = state.Policy.Profile.Features()
	if me, ok := state.Device(n.cfg.DeviceName); ok {
		st.MeshIP, st.Roles = n.ToLocal(me.MeshIP), me.Roles
		switch {
		case state.IsRevoked(me.PublicKey):
			st.CutOff = "revoked"
		case state.IsQuarantined(me.PublicKey):
			st.CutOff = "quarantined"
		}
	}
	byKey := map[string]coord.Device{}
	for _, d := range state.Devices {
		byKey[d.PublicKey] = d
	}
	cur, err := n.wg.Peers(n.cfg.InterfaceName)
	if err != nil {
		return st
	}
	now := time.Now()
	for _, p := range cur {
		d := byKey[p.PublicKey.String()]
		ps := PeerStatus{Quiet: d.Quiet, Name: d.Name, MeshIP: n.ToLocal(d.MeshIP), PublicKey: p.PublicKey.String(),
			LastHandshake: p.LastHandshakeTime, RxBytes: p.ReceiveBytes, TxBytes: p.TransmitBytes}
		if p.Endpoint != nil {
			ps.Endpoint = p.Endpoint.String()
		}
		if n.relay != nil {
			ps.Relayed = n.relay.IsRelayEndpoint(p.Endpoint)
		}
		ps.Online = !p.LastHandshakeTime.IsZero() && now.Sub(p.LastHandshakeTime) < mesh.LiveSessionWindow
		st.Peers = append(st.Peers, ps)
	}
	return st
}

// Network returns the network state as of the last fetch.
func (n *Node) Network() coord.Network {
	n.stMu.RLock()
	defer n.stMu.RUnlock()
	if n.cfg.Map == nil {
		return n.last
	}
	// Everything on this device sees the network in its local range.
	out := n.last
	out.Devices = make([]coord.Device, len(n.last.Devices))
	for i, d := range n.last.Devices {
		d.MeshIP = n.ToLocal(d.MeshIP)
		out.Devices[i] = d
	}
	return out
}

// endpoint is an explicit address other nodes should use to reach this
// one (-advertise). When empty, the coordinator records the source IP it
// sees this node's announcement come from, plus the announced listen
// port — this node's public endpoint behind a port-preserving NAT.
func (n *Node) endpoint() string {
	n.stMu.RLock()
	defer n.stMu.RUnlock()
	return n.cfg.AdvertiseEndpoint
}

// SetAdvertise changes the endpoint others reach this device at (a
// meeting point's public address changed); announced with the next sync.
func (n *Node) SetAdvertise(ep string) {
	n.stMu.Lock()
	n.cfg.AdvertiseEndpoint = ep
	n.stMu.Unlock()
}

// Close releases resources. It does not delete a kernel interface, so a
// restarting agent does not tear down established tunnels. A userspace
// (wireguard-go) interface lives in this process and goes away with it.
func (n *Node) Close() error {
	_ = n.filter.Delete()
	if n.cfg.Gateway != nil {
		_ = n.cfg.Gateway.Delete()
	}
	if n.cfg.Exit != "" && n.link != nil {
		_ = n.link.SetExit(false)
	}
	err := n.wg.Close()
	n.link.Close()
	return err
}

func (n *Node) offers() *coord.Offers {
	if n.cfg.Offers == nil {
		return nil
	}
	return n.cfg.Offers()
}

// localOffers is state with this machine's offered shares and grants
// replaced by its own copy: what the gateway forwards is the owner's
// decision, whatever the network state says.
func (n *Node) localOffers(state coord.Network) coord.Network {
	self := n.cfg.DeviceName
	var o coord.Offers
	if lo := n.offers(); lo != nil {
		o = *lo
	}
	p := state.Policy
	p.Netshares, p.Grants = nil, nil
	for _, s := range state.Policy.Netshares {
		if s.OfferedBy != self {
			p.Netshares = append(p.Netshares, s)
		}
	}
	for _, g := range state.Policy.Grants {
		if g.IssuedBy != self {
			p.Grants = append(p.Grants, g)
		}
	}
	for _, s := range o.Netshares {
		s.Via, s.OfferedBy = self, self
		p.Netshares = append(p.Netshares, s)
	}
	for _, g := range o.Grants {
		g.IssuedBy = self
		p.Grants = append(p.Grants, g)
	}
	if len(o.Handouts) > 0 {
		p.Handouts = append(append([]roles.Handout(nil), p.Handouts...), o.Handouts...)
	}
	state.Policy = p
	return state
}

func (n *Node) presence() *coord.Presence {
	if n.cfg.Presence == nil {
		return nil
	}
	return n.cfg.Presence()
}

// activity is reported only by a gateway of an exclusive resource.
func (n *Node) activity() map[string]time.Time {
	a, ok := n.cfg.Gateway.(activityReporter)
	if !ok {
		return nil
	}
	net := n.Network()
	for _, r := range net.Policy.Resources {
		for _, sn := range r.Shares {
			if s, ok := net.Policy.Share(sn); ok && s.Via == n.cfg.DeviceName {
				if m := a.Activity(); len(m) > 0 {
					return m
				}
				return nil
			}
		}
	}
	return nil
}

func (n *Node) upkeep() *energy.Statement {
	if n.cfg.Upkeep == nil {
		return nil
	}
	return n.cfg.Upkeep()
}

func (n *Node) onionKey() string {
	if n.cfg.OnionKey == nil {
		return ""
	}
	return n.cfg.OnionKey()
}
