package bluetooth

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"sync"
	"time"
)

// Bridge is a radio whose Bluetooth side lives outside Go — the Android
// app, which may use Android's Bluetooth API but not kernel sockets.
//
// Go asks for a connection (Dial); the app picks the request up (Next),
// opens the Bluetooth channel, connects to the bridge's local socket,
// sends the request's token, and copies bytes both ways. Go then has an
// ordinary net.Conn. The app reports failures with Fail.
//
// The local socket is reachable by other processes, so connections are
// only accepted with a dial's random, single-use token (and, where the
// listener can tell, from this process's own user). What runs over the
// connection authenticates the peer itself (Noise), so a bridge can only
// be made to fail, not to impersonate.
//
// It only dials: the app can't listen on a fixed channel, and its own
// address isn't something peers can dial.
type Bridge struct {
	ln      net.Listener
	reqs    chan BridgeRequest
	mu      sync.Mutex
	pending map[string]chan bridgeResult
	// SameUser, if set, says whether an accepted connection comes from
	// this app (checked before the token is even read).
	SameUser func(net.Conn) bool
}

// BridgeRequest asks the app to connect to Addr and hand the connection
// over with Token.
type BridgeRequest struct {
	Token string `json:"token"`
	Addr  string `json:"addr"`
	// Socket is where to hand it over (a unix socket; "@name" is abstract).
	Socket string `json:"socket"`
}

type bridgeResult struct {
	conn net.Conn
	err  error
}

const tokenLen = 32 // hex chars

// NewBridge listens on a fresh abstract unix socket.
func NewBridge() (*Bridge, error) {
	name := make([]byte, 12)
	rand.Read(name)
	ln, err := net.Listen("unix", "@ratlines-bt-"+hex.EncodeToString(name))
	if err != nil {
		return nil, err
	}
	b := &Bridge{ln: ln, reqs: make(chan BridgeRequest, 16), pending: map[string]chan bridgeResult{}}
	go b.accept()
	return b, nil
}

// Close stops the bridge.
func (b *Bridge) Close() error { return b.ln.Close() }

func (b *Bridge) accept() {
	for {
		c, err := b.ln.Accept()
		if err != nil {
			return
		}
		go func() {
			if b.SameUser != nil && !b.SameUser(c) {
				c.Close()
				return
			}
			_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
			tok := make([]byte, tokenLen)
			if _, err := io.ReadFull(c, tok); err != nil {
				c.Close()
				return
			}
			_ = c.SetReadDeadline(time.Time{})
			b.mu.Lock()
			ch, ok := b.pending[string(tok)]
			delete(b.pending, string(tok))
			b.mu.Unlock()
			if !ok {
				c.Close()
				return
			}
			ch <- bridgeResult{conn: c}
		}()
	}
}

// Addr is empty: nobody can dial an Android phone.
func (b *Bridge) Addr() string { return "" }

// DialOnly tells the gossip layer this radio never accepts connections.
func (b *Bridge) DialOnly() bool { return true }

// Listen returns a listener that never accepts.
func (b *Bridge) Listen() (net.Listener, error) {
	return &idleListener{done: make(chan struct{})}, nil
}

// Dial asks the app for a connection to addr.
func (b *Bridge) Dial(ctx context.Context, addr string) (net.Conn, error) {
	raw := make([]byte, tokenLen/2)
	rand.Read(raw)
	tok := hex.EncodeToString(raw)
	ch := make(chan bridgeResult, 1)
	b.mu.Lock()
	b.pending[tok] = ch
	b.mu.Unlock()
	defer func() {
		b.mu.Lock()
		delete(b.pending, tok)
		b.mu.Unlock()
	}()
	select {
	case b.reqs <- BridgeRequest{Token: tok, Addr: addr, Socket: b.ln.Addr().String()}:
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	select {
	case r := <-ch:
		return r.conn, r.err
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// Next waits up to wait for a connection request (nil if none).
func (b *Bridge) Next(wait time.Duration) *BridgeRequest {
	select {
	case r := <-b.reqs:
		return &r
	case <-time.After(wait):
		return nil
	}
}

// Fail reports that the app couldn't connect for a request.
func (b *Bridge) Fail(token, reason string) {
	b.mu.Lock()
	ch, ok := b.pending[token]
	delete(b.pending, token)
	b.mu.Unlock()
	if ok {
		if reason == "" {
			reason = "failed"
		}
		ch <- bridgeResult{err: fmt.Errorf("bluetooth: %s", reason)}
	}
}

type idleListener struct {
	once sync.Once
	done chan struct{}
}

func (l *idleListener) Accept() (net.Conn, error) { <-l.done; return nil, net.ErrClosed }
func (l *idleListener) Close() error              { l.once.Do(func() { close(l.done) }); return nil }
func (l *idleListener) Addr() net.Addr            { return btAddr("") }

// --- radios registered by name, for Open

var (
	regMu      sync.Mutex
	registered = map[string]Radio{}
)

// Register makes Open(name) return r (e.g. the Android app's Bridge).
func Register(name string, r Radio) {
	regMu.Lock()
	defer regMu.Unlock()
	if r == nil {
		delete(registered, name)
		return
	}
	registered[name] = r
}

func lookup(name string) (Radio, bool) {
	regMu.Lock()
	defer regMu.Unlock()
	r, ok := registered[name]
	return r, ok
}
