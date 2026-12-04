package p2p

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"strconv"
	"sync"
	"time"

	"github.com/ipfs/go-cid"
	"github.com/libp2p/go-libp2p"
	dht "github.com/libp2p/go-libp2p-kad-dht"
	"github.com/libp2p/go-libp2p/core/host"
	"github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/libp2p/go-libp2p/core/protocol"
	"github.com/libp2p/go-libp2p/core/routing"
	mh "github.com/multiformats/go-multihash"
)

// Where a short code (pkg/pair) finds its long one. The device that made
// the code offers the long code, encrypted with the short one, under a
// name that comes from it too; the new device looks for that name two
// ways at once:
//
//   - nearby: a broadcast on the local network (UDP ShortPort);
//   - anywhere: the public IPFS DHT, with a separate, short-lived libp2p
//     host (the networks' own swarms are private: a new device can't
//     enter them before it has the long code).
//
// Neither the name nor what's sent says anything without the short code.

// ShortPort is where devices answer for short codes on the local network.
const ShortPort = 4004

const shortProto = protocol.ID("/ratlines/short/1.0.0")

var (
	lanAsk    = []byte("RLS1?")
	lanAnswer = []byte("RLS1!")
)

// ShortServer offers long codes for short ones.
type ShortServer struct {
	Logger *slog.Logger

	mu     sync.Mutex
	offers map[string]*shortOffer
}

type shortOffer struct {
	blob   []byte
	until  time.Time
	cancel context.CancelFunc
}

// Offer makes blob findable by id until then (or Withdraw).
func (s *ShortServer) Offer(id, blob []byte, until time.Time) {
	ctx, cancel := context.WithDeadline(context.Background(), until)
	s.mu.Lock()
	if s.offers == nil {
		s.offers = map[string]*shortOffer{}
	}
	if old := s.offers[string(id)]; old != nil {
		old.cancel()
	}
	s.offers[string(id)] = &shortOffer{blob: blob, until: until, cancel: cancel}
	s.mu.Unlock()
	go s.announce(ctx, id, blob)
}

// Withdraw ends an offer.
func (s *ShortServer) Withdraw(id []byte) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if o := s.offers[string(id)]; o != nil {
		o.cancel()
		delete(s.offers, string(id))
	}
}

func (s *ShortServer) lookup(id []byte) []byte {
	s.mu.Lock()
	defer s.mu.Unlock()
	o := s.offers[string(id)]
	if o == nil || time.Now().After(o.until) {
		return nil
	}
	return o.blob
}

// ServeLAN answers broadcasts on the local network until ctx ends.
func (s *ShortServer) ServeLAN(ctx context.Context) error {
	pc, err := net.ListenPacket("udp4", net.JoinHostPort("", strconv.Itoa(ShortPort)))
	if err != nil {
		return err
	}
	go func() { <-ctx.Done(); pc.Close() }()
	buf := make([]byte, 2048)
	for {
		n, from, err := pc.ReadFrom(buf)
		if err != nil {
			return ctx.Err()
		}
		msg := buf[:n]
		if !bytes.HasPrefix(msg, lanAsk) || len(msg) != len(lanAsk)+32 {
			continue
		}
		id := msg[len(lanAsk):]
		if blob := s.lookup(id); blob != nil {
			pc.WriteTo(append(append(append([]byte{}, lanAnswer...), id...), blob...), from)
		}
	}
}

// announce keeps the offer on the public DHT while it lasts.
func (s *ShortServer) announce(ctx context.Context, id, blob []byte) {
	h, kad, err := publicHost(ctx)
	if err != nil {
		s.log("short code: no public DHT", "err", err)
		return
	}
	defer h.Close()
	h.SetStreamHandler(shortProto, func(st network.Stream) {
		defer st.Close()
		st.SetDeadline(time.Now().Add(30 * time.Second))
		ask := make([]byte, 32)
		if _, err := io.ReadFull(st, ask); err != nil || !bytes.Equal(ask, id) {
			return
		}
		st.Write(blob)
	})
	c := shortCID(id)
	// The DHT's search for the closest peers often doesn't settle; when
	// its time is up, Provide still stores the record with the closest it
	// found, and says the time was up. So: a minute each time, and often,
	// so more of the closest peers get it.
	for {
		pctx, cancel := context.WithTimeout(ctx, time.Minute)
		t := time.Now()
		err := kad.Provide(pctx, c, true)
		cancel()
		switch {
		case err == nil:
			s.log("short code: on the public DHT", "took", time.Since(t).Round(time.Second))
		case errors.Is(err, context.DeadlineExceeded) && ctx.Err() == nil:
			s.log("short code: on the public DHT, with the closest peers found in a minute")
		case ctx.Err() == nil:
			s.log("short code: announcing", "err", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(2 * time.Minute):
		}
	}
}

func (s *ShortServer) log(msg string, args ...any) {
	if s.Logger != nil {
		s.Logger.Info(msg, args...)
	}
}

func shortCID(id []byte) cid.Cid {
	m, _ := mh.Sum(id, mh.SHA2_256, -1)
	return cid.NewCidV1(cid.Raw, m)
}

// publicHost is a short-lived libp2p host on the public IPFS DHT, with
// what NAT traversal there is (hole punching, relays the DHT knows).
func publicHost(ctx context.Context) (host.Host, *dht.IpfsDHT, error) {
	var kad *dht.IpfsDHT
	relays := func(ctx context.Context, num int) <-chan peer.AddrInfo {
		out := make(chan peer.AddrInfo, num)
		go func() {
			defer close(out)
			if kad == nil {
				return
			}
			for i, p := range kad.RoutingTable().ListPeers() {
				if i >= num {
					return
				}
				select {
				case out <- kad.Host().Peerstore().PeerInfo(p):
				case <-ctx.Done():
					return
				}
			}
		}()
		return out
	}
	h, err := libp2p.New(
		libp2p.NATPortMap(),
		libp2p.EnableHolePunching(),
		libp2p.EnableRelay(),
		libp2p.EnableAutoRelayWithPeerSource(relays),
		libp2p.Routing(func(h host.Host) (routing.PeerRouting, error) {
			var err error
			kad, err = dht.New(h, dht.Mode(dht.ModeClient), dht.BootstrapPeers(dht.GetDefaultBootstrapPeerAddrInfos()...))
			return kad, err
		}),
	)
	if err != nil {
		return nil, nil, err
	}
	var wg sync.WaitGroup
	ok := false
	var mu sync.Mutex
	for _, p := range dht.GetDefaultBootstrapPeerAddrInfos() {
		wg.Add(1)
		go func() {
			defer wg.Done()
			cctx, cancel := context.WithTimeout(ctx, 20*time.Second)
			defer cancel()
			if h.Connect(cctx, p) == nil {
				mu.Lock()
				ok = true
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
	if !ok {
		h.Close()
		return nil, nil, errors.New("can't reach the public DHT")
	}
	kad.Bootstrap(ctx)
	// A table with enough peers before asking it anything: with only a
	// few, announcing takes long or fails.
	for i := 0; i < 30 && kad.RoutingTable().Size() < 30 && ctx.Err() == nil; i++ {
		time.Sleep(time.Second)
	}
	return h, kad, nil
}

// FindShort looks for the long code offered under id: nearby and on the
// public DHT at once; the first answer counts.
func FindShort(ctx context.Context, id []byte, logger *slog.Logger) ([]byte, error) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	got := make(chan []byte, 2)
	var mu sync.Mutex
	why := "nobody announced it there"
	go func() {
		if b, err := findLAN(ctx, id); err == nil {
			got <- b
		}
	}()
	go func() {
		b, err := findDHT(ctx, id, func(w string) { mu.Lock(); why = w; mu.Unlock() })
		if err == nil {
			got <- b
		}
	}()
	select {
	case b := <-got:
		return b, nil
	case <-ctx.Done():
		mu.Lock()
		defer mu.Unlock()
		return nil, errors.New("nobody offers that code nearby, and on the internet " + why + ": is it still open on the other device, and typed right?")
	}
}

func findLAN(ctx context.Context, id []byte) ([]byte, error) {
	pc, err := net.ListenPacket("udp4", ":0")
	if err != nil {
		return nil, err
	}
	defer pc.Close()
	go func() { <-ctx.Done(); pc.Close() }()
	ask := append(append([]byte{}, lanAsk...), id...)
	targets := Broadcasts(ShortPort)
	go func() {
		for i := 0; ctx.Err() == nil; i++ {
			for _, t := range targets {
				pc.WriteTo(ask, t)
			}
			select {
			case <-ctx.Done():
			case <-time.After(time.Duration(min(1+i, 5)) * time.Second):
			}
		}
	}()
	buf := make([]byte, 4096)
	prefix := append(append([]byte{}, lanAnswer...), id...)
	for {
		n, _, err := pc.ReadFrom(buf)
		if err != nil {
			return nil, err
		}
		if bytes.HasPrefix(buf[:n], prefix) {
			return append([]byte{}, buf[len(prefix):n]...), nil
		}
	}
}

var (
	lanMu     sync.Mutex
	lanBcasts []net.IP
)

// SetLANBroadcasts tells the local networks' broadcast addresses, where
// this program can't list them itself (Android: the app asks the system).
func SetLANBroadcasts(ips []string) {
	var out []net.IP
	for _, s := range ips {
		if ip := net.ParseIP(s).To4(); ip != nil {
			out = append(out, ip)
		}
	}
	lanMu.Lock()
	lanBcasts = out
	lanMu.Unlock()
}

// Broadcasts are this machine's local networks' broadcast addresses, at port.
func Broadcasts(port int) []net.Addr {
	out := []net.Addr{&net.UDPAddr{IP: net.IPv4bcast, Port: port}}
	lanMu.Lock()
	for _, ip := range lanBcasts {
		out = append(out, &net.UDPAddr{IP: ip, Port: port})
	}
	lanMu.Unlock()
	ifs, _ := net.Interfaces()
	for _, i := range ifs {
		if i.Flags&net.FlagUp == 0 || i.Flags&net.FlagBroadcast == 0 || i.Flags&net.FlagLoopback != 0 {
			continue
		}
		as, _ := i.Addrs()
		for _, a := range as {
			n, ok := a.(*net.IPNet)
			if !ok || n.IP.To4() == nil {
				continue
			}
			ip := n.IP.To4()
			b := make(net.IP, 4)
			for k := range b {
				b[k] = ip[k] | ^n.Mask[k]
			}
			out = append(out, &net.UDPAddr{IP: b, Port: port})
		}
	}
	return out
}

func findDHT(ctx context.Context, id []byte, why func(string)) ([]byte, error) {
	h, kad, err := publicHost(ctx)
	if err != nil {
		why("the public DHT can't be reached (" + err.Error() + ")")
		return nil, err
	}
	defer h.Close()
	// Rounds of half a minute: a search doesn't always settle, and one
	// begun before the code was announced would never see it.
	for ctx.Err() == nil {
		rctx, cancel := context.WithTimeout(ctx, 30*time.Second)
		for p := range kad.FindProvidersAsync(rctx, shortCID(id), 10) {
			if p.ID == h.ID() {
				continue
			}
			b, err := askPeer(ctx, h, p, id)
			if err == nil {
				cancel()
				return b, nil
			}
			why("the device that offers it can't be reached (" + err.Error() + ")")
		}
		cancel()
		select {
		case <-ctx.Done():
		case <-time.After(2 * time.Second): // it may only now be announced
		}
	}
	return nil, ctx.Err()
}

func askPeer(ctx context.Context, h host.Host, p peer.AddrInfo, id []byte) ([]byte, error) {
	cctx, cancel := context.WithTimeout(network.WithAllowLimitedConn(ctx, "short code"), 45*time.Second)
	defer cancel()
	if err := h.Connect(cctx, p); err != nil {
		return nil, err
	}
	st, err := h.NewStream(cctx, p.ID, shortProto)
	if err != nil {
		return nil, err
	}
	defer st.Close()
	st.SetDeadline(time.Now().Add(30 * time.Second))
	if _, err := st.Write(id); err != nil {
		return nil, err
	}
	st.CloseWrite()
	return io.ReadAll(io.LimitReader(st, 16<<10))
}
