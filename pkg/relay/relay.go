// Package relay carries WireGuard packets between two peers that can't
// reach each other directly — typically when one sits behind a symmetric
// NAT (common on mobile carriers), which picks a new public port for
// every destination, so no endpoint guess or hole punch can work.
//
// Kernel WireGuard can't wrap its packets for a relay, so the agent runs
// a Forwarder: for each relayed peer it opens a UDP socket on loopback
// and points that peer's WireGuard endpoint at it. Packets WireGuard
// sends there are carried over a Transport (the coordinator's relay
// service, or a libp2p stream in decentralized mode) to the peer's agent,
// which hands them to its own WireGuard from its loopback socket for us.
//
// Only one side has to choose the relay: WireGuard on the other side
// "roams" to wherever authenticated packets come from, which is now its
// agent's loopback socket. WireGuard's own encryption is end to end; the
// relay only ever sees ciphertext.
package relay

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"sync"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

// Transport moves packets to and from peers, addressed by WireGuard key.
type Transport interface {
	Send(to wgtypes.Key, pkt []byte) error
	// SetReceiver registers where packets from peers are delivered.
	SetReceiver(func(from wgtypes.Key, pkt []byte))
	Close() error
}

// MaxPacket bounds a relayed packet (WireGuard packets fit easily).
const MaxPacket = 65535 - wgtypes.KeyLen

// WriteFrame writes one frame: 2-byte big-endian length of (key+payload),
// the 32-byte peer key, then the payload.
func WriteFrame(w io.Writer, key wgtypes.Key, pkt []byte) error {
	if len(pkt) > MaxPacket {
		return fmt.Errorf("relay: packet too large (%d bytes)", len(pkt))
	}
	buf := make([]byte, 2+wgtypes.KeyLen+len(pkt))
	binary.BigEndian.PutUint16(buf, uint16(wgtypes.KeyLen+len(pkt)))
	copy(buf[2:], key[:])
	copy(buf[2+wgtypes.KeyLen:], pkt)
	_, err := w.Write(buf)
	return err
}

// ReadFrame reads one frame written by WriteFrame.
func ReadFrame(r io.Reader) (wgtypes.Key, []byte, error) {
	var hdr [2]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return wgtypes.Key{}, nil, err
	}
	n := int(binary.BigEndian.Uint16(hdr[:]))
	if n < wgtypes.KeyLen {
		return wgtypes.Key{}, nil, errors.New("relay: short frame")
	}
	body := make([]byte, n)
	if _, err := io.ReadFull(r, body); err != nil {
		return wgtypes.Key{}, nil, err
	}
	var k wgtypes.Key
	copy(k[:], body[:wgtypes.KeyLen])
	return k, body[wgtypes.KeyLen:], nil
}

// Forwarder bridges this host's WireGuard and a Transport.
type Forwarder struct {
	wg     *net.UDPAddr // 127.0.0.1:<WireGuard listen port>
	tr     Transport
	logger *slog.Logger

	mu     sync.Mutex
	socks  map[wgtypes.Key]*net.UDPConn
	isPeer func(wgtypes.Key) bool
	closed bool
}

// NewForwarder bridges WireGuard listening on wgPort with tr. isPeer
// decides which keys may be bridged at all (current WireGuard peers);
// packets from anyone else are dropped.
func NewForwarder(wgPort int, tr Transport, isPeer func(wgtypes.Key) bool, logger *slog.Logger) *Forwarder {
	if logger == nil {
		logger = slog.Default()
	}
	f := &Forwarder{
		wg:     &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: wgPort},
		tr:     tr,
		logger: logger,
		socks:  map[wgtypes.Key]*net.UDPConn{},
		isPeer: isPeer,
	}
	tr.SetReceiver(f.fromPeer)
	return f
}

// Endpoint returns the loopback address to point peer's WireGuard
// endpoint at, so its traffic goes through the relay.
func (f *Forwarder) Endpoint(peer wgtypes.Key) (*net.UDPAddr, error) {
	c, err := f.sock(peer)
	if err != nil {
		return nil, err
	}
	return c.LocalAddr().(*net.UDPAddr), nil
}

// IsRelayEndpoint reports whether addr is one of this forwarder's
// loopback sockets.
func (f *Forwarder) IsRelayEndpoint(addr *net.UDPAddr) bool {
	if addr == nil || !addr.IP.IsLoopback() {
		return false
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, c := range f.socks {
		if c.LocalAddr().(*net.UDPAddr).Port == addr.Port {
			return true
		}
	}
	return false
}

func (f *Forwarder) sock(peer wgtypes.Key) (*net.UDPConn, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.closed {
		return nil, errors.New("relay: forwarder closed")
	}
	if c, ok := f.socks[peer]; ok {
		return c, nil
	}
	c, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		return nil, fmt.Errorf("relay: open loopback socket: %w", err)
	}
	f.socks[peer] = c
	go f.toPeer(peer, c)
	return c, nil
}

// toPeer carries what WireGuard sends to peer's loopback socket out
// over the transport.
func (f *Forwarder) toPeer(peer wgtypes.Key, c *net.UDPConn) {
	buf := make([]byte, 65535)
	for {
		n, from, err := c.ReadFromUDP(buf)
		if err != nil {
			return
		}
		// Only our own WireGuard may use this socket.
		if from.Port != f.wg.Port || !from.IP.IsLoopback() {
			continue
		}
		if err := f.tr.Send(peer, append([]byte(nil), buf[:n]...)); err != nil {
			f.logger.Debug("relay: send failed", "peer", peer.String(), "err", err)
		}
	}
}

// fromPeer hands a packet from peer to WireGuard, from peer's loopback
// socket, so WireGuard associates it with that peer's endpoint.
func (f *Forwarder) fromPeer(peer wgtypes.Key, pkt []byte) {
	if f.isPeer != nil && !f.isPeer(peer) {
		return
	}
	c, err := f.sock(peer)
	if err != nil {
		return
	}
	_, _ = c.WriteToUDP(pkt, f.wg)
}

// Close stops all loopback sockets and the transport.
func (f *Forwarder) Close() error {
	f.mu.Lock()
	f.closed = true
	for _, c := range f.socks {
		c.Close()
	}
	f.socks = nil
	f.mu.Unlock()
	return f.tr.Close()
}
