package relay

import (
	"bufio"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"sync"
	"time"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"

	"github.com/I232826/Ratlines/pkg/netmark"
)

// UpgradeProtocol is the HTTP Upgrade token for a relay connection.
const UpgradeProtocol = "ratlines-relay"

// --- Hub (server side)

// Hub routes frames between connected, already-authenticated devices.
type Hub struct {
	allow  func(from, to wgtypes.Key) bool
	logger *slog.Logger

	mu    sync.Mutex
	conns map[wgtypes.Key]*hubConn
}

type hubConn struct {
	out  chan []byte
	done chan struct{}
}

// NewHub creates a hub. allow decides whether from may send to to (e.g.
// both enrolled, neither cut off, and their roles share a tunnel).
func NewHub(allow func(from, to wgtypes.Key) bool, logger *slog.Logger) *Hub {
	if logger == nil {
		logger = slog.Default()
	}
	return &Hub{allow: allow, logger: logger, conns: map[wgtypes.Key]*hubConn{}}
}

// Serve runs one device's connection until it closes. A newer
// connection for the same key replaces an older one.
func (h *Hub) Serve(self wgtypes.Key, rw io.ReadWriteCloser) {
	hc := &hubConn{out: make(chan []byte, 512), done: make(chan struct{})}
	h.mu.Lock()
	if old, ok := h.conns[self]; ok {
		close(old.done)
	}
	h.conns[self] = hc
	h.mu.Unlock()

	defer func() {
		h.mu.Lock()
		if h.conns[self] == hc {
			delete(h.conns, self)
		}
		h.mu.Unlock()
		rw.Close()
	}()

	go func() {
		for {
			select {
			case <-hc.done:
				rw.Close()
				return
			case b := <-hc.out:
				if _, err := rw.Write(b); err != nil {
					rw.Close()
					return
				}
			}
		}
	}()

	for {
		to, pkt, err := ReadFrame(rw)
		if err != nil {
			return
		}
		if !h.allow(self, to) {
			continue
		}
		h.mu.Lock()
		dst := h.conns[to]
		h.mu.Unlock()
		if dst == nil {
			continue // not connected: drop, as UDP would
		}
		var b bufferWriter
		_ = WriteFrame(&b, self, pkt)
		select {
		case dst.out <- b:
		default: // receiver too slow: drop rather than stall the sender
		}
	}
}

// Connected reports whether a device currently holds a relay connection.
func (h *Hub) Connected(k wgtypes.Key) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	_, ok := h.conns[k]
	return ok
}

type bufferWriter []byte

func (b *bufferWriter) Write(p []byte) (int, error) { *b = append(*b, p...); return len(p), nil }

// --- Client

// Client is a Transport over a relay connection that it keeps open,
// reconnecting with backoff.
type Client struct {
	dial   func(ctx context.Context) (io.ReadWriteCloser, error)
	logger *slog.Logger

	mu   sync.Mutex
	conn io.ReadWriteCloser
	recv func(from wgtypes.Key, pkt []byte)
	wmu  sync.Mutex

	cancel context.CancelFunc
}

// NewClient starts connecting with dial and keeps the connection up
// until Close.
func NewClient(ctx context.Context, dial func(ctx context.Context) (io.ReadWriteCloser, error), logger *slog.Logger) *Client {
	if logger == nil {
		logger = slog.Default()
	}
	ctx, cancel := context.WithCancel(ctx)
	c := &Client{dial: dial, logger: logger, cancel: cancel}
	go c.run(ctx)
	return c
}

func (c *Client) run(ctx context.Context) {
	backoff := time.Second
	for ctx.Err() == nil {
		conn, err := c.dial(ctx)
		if err != nil {
			c.logger.Debug("relay: connect failed", "err", err)
			select {
			case <-ctx.Done():
				return
			case <-time.After(backoff):
			}
			if backoff *= 2; backoff > 30*time.Second {
				backoff = 30 * time.Second
			}
			continue
		}
		backoff = time.Second
		c.mu.Lock()
		c.conn = conn
		c.mu.Unlock()
		c.logger.Info("relay: connected")

		go func() { <-ctx.Done(); conn.Close() }()
		for {
			from, pkt, err := ReadFrame(conn)
			if err != nil {
				break
			}
			c.mu.Lock()
			recv := c.recv
			c.mu.Unlock()
			if recv != nil {
				recv(from, pkt)
			}
		}
		c.mu.Lock()
		c.conn = nil
		c.mu.Unlock()
		conn.Close()
	}
}

var errNotConnected = errors.New("relay: not connected")

// Send implements Transport.
func (c *Client) Send(to wgtypes.Key, pkt []byte) error {
	c.mu.Lock()
	conn := c.conn
	c.mu.Unlock()
	if conn == nil {
		return errNotConnected
	}
	c.wmu.Lock()
	defer c.wmu.Unlock()
	return WriteFrame(conn, to, pkt)
}

// SetReceiver implements Transport.
func (c *Client) SetReceiver(f func(from wgtypes.Key, pkt []byte)) {
	c.mu.Lock()
	c.recv = f
	c.mu.Unlock()
}

// Close implements Transport.
func (c *Client) Close() error {
	c.cancel()
	return nil
}

// Connected reports whether the relay connection is currently up.
func (c *Client) Connected() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.conn != nil
}

// DialHTTP opens a relay connection: an HTTP request upgraded to a raw
// byte stream. prepare adds authentication to the request.
func DialHTTP(ctx context.Context, rawURL string, prepare func(*http.Request) error) (io.ReadWriteCloser, error) {
	u, err := url.Parse(rawURL)
	if err != nil {
		return nil, err
	}
	host := u.Host
	if u.Port() == "" {
		if u.Scheme == "https" {
			host += ":443"
		} else {
			host += ":80"
		}
	}
	d := *netmark.Dialer(10*time.Second, 25*time.Second) // bypasses an exit
	var conn net.Conn
	if u.Scheme == "https" {
		conn, err = (&tls.Dialer{NetDialer: &d, Config: &tls.Config{ServerName: u.Hostname(), MinVersion: tls.VersionTLS12}}).DialContext(ctx, "tcp", host)
	} else {
		conn, err = d.DialContext(ctx, "tcp", host)
	}
	if err != nil {
		return nil, err
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		conn.Close()
		return nil, err
	}
	req.Header.Set("Connection", "Upgrade")
	req.Header.Set("Upgrade", UpgradeProtocol)
	if prepare != nil {
		if err := prepare(req); err != nil {
			conn.Close()
			return nil, err
		}
	}
	_ = conn.SetDeadline(time.Now().Add(15 * time.Second))
	if err := req.Write(conn); err != nil {
		conn.Close()
		return nil, err
	}
	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, req)
	if err != nil {
		conn.Close()
		return nil, err
	}
	if resp.StatusCode != http.StatusSwitchingProtocols {
		msg, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		conn.Close()
		return nil, fmt.Errorf("relay: %s: %s", resp.Status, msg)
	}
	_ = conn.SetDeadline(time.Time{})
	return &rwc{Reader: br, Writer: conn, Closer: conn}, nil
}

// Accept completes the server side of DialHTTP: it hijacks the HTTP
// connection after the caller has authenticated the request.
func Accept(w http.ResponseWriter) (io.ReadWriteCloser, error) {
	hj, ok := w.(http.Hijacker)
	if !ok {
		return nil, errors.New("relay: connection can't be hijacked")
	}
	conn, brw, err := hj.Hijack()
	if err != nil {
		return nil, err
	}
	_, _ = brw.WriteString("HTTP/1.1 101 Switching Protocols\r\nUpgrade: " + UpgradeProtocol + "\r\nConnection: Upgrade\r\n\r\n")
	if err := brw.Flush(); err != nil {
		conn.Close()
		return nil, err
	}
	_ = conn.SetDeadline(time.Time{})
	return &rwc{Reader: brw.Reader, Writer: conn, Closer: conn}, nil
}

type rwc struct {
	io.Reader
	io.Writer
	io.Closer
}
