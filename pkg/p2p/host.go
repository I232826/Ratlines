package p2p

import (
	"context"
	"fmt"
	"log/slog"
	"net/netip"
	"sync"
	"time"

	"github.com/libp2p/go-libp2p"
	dht "github.com/libp2p/go-libp2p-kad-dht"
	"github.com/libp2p/go-libp2p/core/host"
	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/libp2p/go-libp2p/core/routing"
	"github.com/libp2p/go-libp2p/p2p/transport/tcp"
	ma "github.com/multiformats/go-multiaddr"
)

// Config configures the libp2p host.
type Config struct {
	// StateDir holds the persistent libp2p identity key.
	StateDir string
	// NetworkKey is the hex private-network key shared by all nodes.
	NetworkKey string
	// ListenAddrs are multiaddrs to listen on. Defaults to TCP on all
	// interfaces, port 4001.
	ListenAddrs []string
	// Bootstrap are known peers used to join the DHT. These are the
	// always-on nodes of ARCHITECTURE.md §3 — a convenience for finding
	// the network quickly, not something the mesh depends on staying up.
	Bootstrap []string
	// DHTServer makes this node serve DHT queries for others. Set on
	// always-on nodes with stable addresses; leave false on phones and
	// laptops, which come and go.
	DHTServer bool
	// Announce are addresses this node is reachable at besides those it
	// sees itself (a public address forwarded to it by a router).
	Announce []string
	// MeetingPoint: others find the network through this node (a router
	// forwards its port to it). It learns its public address from its
	// peers and announces it as it changes (meeting.go).
	MeetingPoint bool
	// PublicPort is the port forwarded to it (default: its listen port).
	PublicPort int
}

// Node is a running libp2p host plus its DHT.
type Node struct {
	bootstrap []peer.AddrInfo
	host      host.Host
	dht       *dht.IpfsDHT
	logger    *slog.Logger
	book      *peerBook
	ann       *announced
	meeting   bool

	pubMu    sync.Mutex
	public   netip.Addr
	pending  netip.Addr // a new address one peer reported, to confirm
	onPublic []func(netip.Addr)
}

// NewNode starts a libp2p host.
//
// Only TCP is enabled: libp2p's private-network (PSK) support does not
// cover QUIC, and the PSK is what keeps outsiders off the network.
// Hole punching and relay still work over TCP.
func NewNode(ctx context.Context, cfg Config, logger *slog.Logger) (*Node, error) {
	if logger == nil {
		logger = slog.Default()
	}

	priv, err := LoadOrCreateHostKey(cfg.StateDir)
	if err != nil {
		return nil, err
	}

	psk, err := ParsePSK(cfg.NetworkKey)
	if err != nil {
		return nil, err
	}

	listen := cfg.ListenAddrs
	if len(listen) == 0 {
		listen = []string{"/ip4/0.0.0.0/tcp/4001", "/ip6/::/tcp/4001"}
	}

	bootstrap, err := parsePeers(cfg.Bootstrap)
	if err != nil {
		return nil, err
	}

	var kad *dht.IpfsDHT
	opts := []libp2p.Option{
		libp2p.Identity(priv),
		libp2p.PrivateNetwork(psk),
		libp2p.ListenAddrStrings(listen...),
		libp2p.Transport(tcp.NewTCPTransport),
		// NAT traversal: discover our reachability, punch directly where
		// possible, fall back to relays where not.
		libp2p.NATPortMap(),
		libp2p.EnableNATService(),
		libp2p.EnableHolePunching(),
		libp2p.EnableRelay(),
		libp2p.Routing(func(h host.Host) (routing.PeerRouting, error) {
			mode := dht.ModeAuto
			if cfg.DHTServer {
				mode = dht.ModeServer
			}
			kad, err = dht.New(h,
				dht.Mode(mode),
				dht.BootstrapPeers(bootstrap...),
				// Keep this DHT separate from the public IPFS one.
				dht.ProtocolPrefix("/ratlines"),
			)
			return kad, err
		}),
	}
	if len(bootstrap) > 0 {
		opts = append(opts, libp2p.EnableAutoRelayWithStaticRelays(bootstrap))
	}
	ann := &announced{}
	for _, a := range cfg.Announce {
		m, err := ma.NewMultiaddr(a)
		if err != nil {
			return nil, fmt.Errorf("p2p: announce %q: %w", a, err)
		}
		ann.fixed = append(ann.fixed, m)
	}
	opts = append(opts, libp2p.AddrsFactory(ann.factory))

	h, err := libp2p.New(opts...)
	if err != nil {
		return nil, fmt.Errorf("p2p: start host: %w", err)
	}

	if kad == nil {
		_ = h.Close()
		return nil, fmt.Errorf("p2p: dht was not initialised")
	}
	if err := kad.Bootstrap(ctx); err != nil {
		_ = h.Close()
		return nil, fmt.Errorf("p2p: bootstrap dht: %w", err)
	}

	n := &Node{host: h, dht: kad, logger: logger, book: loadPeerBook(cfg.StateDir), ann: ann, meeting: cfg.MeetingPoint}
	h.SetStreamHandler(whoamiProtocol, n.answerWhoami)
	n.bootstrap = bootstrap
	n.connectBootstrap(ctx, bootstrap)
	go n.reconnectLoop(ctx)
	if cfg.MeetingPoint {
		port := cfg.PublicPort
		if port == 0 {
			port = listenPort(listen)
		}
		go n.trackPublicAddress(ctx, port)
	}

	logger.Info("p2p host started", "peer_id", h.ID().String(), "addrs", h.Addrs())
	return n, nil
}

// connectBootstrap dials the known peers. Failures are logged and
// ignored: a node that cannot reach any bootstrap peer is isolated for
// now but still functional, and will connect when one appears.
func (n *Node) connectBootstrap(ctx context.Context, peers []peer.AddrInfo) {
	// All at once: peers that are off don't hold up the ones that are on
	// (one after another, each one off cost 15 seconds).
	var wg sync.WaitGroup
	for _, p := range peers {
		if p.ID == n.host.ID() {
			continue
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			dialCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
			defer cancel()
			if err := n.host.Connect(dialCtx, p); err != nil {
				n.logger.Warn("bootstrap peer unreachable", "peer", p.ID.String(), "err", err)
			} else {
				n.logger.Info("connected to bootstrap peer", "peer", p.ID.String())
			}
		}()
	}
	wg.Wait()
}

// Host returns the underlying libp2p host.
func (n *Node) Host() host.Host { return n.host }

// ID returns this node's libp2p peer ID.
func (n *Node) ID() peer.ID { return n.host.ID() }

// Addrs returns the addresses this host is reachable on, as full
// multiaddrs including the peer ID — the form other nodes need to use
// as a bootstrap entry.
func (n *Node) Addrs() []string {
	info := peer.AddrInfo{ID: n.host.ID(), Addrs: n.host.Addrs()}
	addrs, err := peer.AddrInfoToP2pAddrs(&info)
	if err != nil {
		return nil
	}
	out := make([]string, 0, len(addrs))
	for _, a := range addrs {
		out = append(out, a.String())
	}
	return out
}

// Peers returns the currently connected peers.
func (n *Node) Peers() []peer.ID {
	return n.host.Network().Peers()
}

// Close shuts down the DHT and host.
func (n *Node) Close() error {
	if err := n.dht.Close(); err != nil {
		_ = n.host.Close()
		return err
	}
	return n.host.Close()
}

// parsePeers converts bootstrap multiaddr strings into AddrInfos.
func parsePeers(addrs []string) ([]peer.AddrInfo, error) {
	out := make([]peer.AddrInfo, 0, len(addrs))
	for _, s := range addrs {
		if s == "" {
			continue
		}
		m, err := ma.NewMultiaddr(s)
		if err != nil {
			return nil, fmt.Errorf("p2p: bad bootstrap address %q: %w", s, err)
		}
		info, err := peer.AddrInfoFromP2pAddr(m)
		if err != nil {
			return nil, fmt.Errorf("p2p: bootstrap address %q must include a peer ID: %w", s, err)
		}
		out = append(out, *info)
	}
	return out, nil
}
