package bluetooth

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"sync"
	"time"
)

// --- a simulated radio over unix sockets, for multi-process tests

type simRadio struct {
	dir, name string
}

var simName = regexp.MustCompile(`^[a-zA-Z0-9_.-]{1,64}$`)

// OpenSim opens a simulated radio: DIR/NAME. All sim radios sharing DIR
// are in range of each other; Addr is NAME.
func OpenSim(spec string) (Radio, error) {
	dir, name := filepath.Split(spec)
	if dir == "" || !simName.MatchString(name) {
		return nil, fmt.Errorf("sim radio wants DIR/NAME, got %q", spec)
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	return &simRadio{dir: filepath.Clean(dir), name: name}, nil
}

func (r *simRadio) Addr() string { return r.name }

func (r *simRadio) Listen() (net.Listener, error) {
	path := filepath.Join(r.dir, r.name+".sock")
	_ = os.Remove(path)
	return net.Listen("unix", path)
}

func (r *simRadio) Dial(ctx context.Context, addr string) (net.Conn, error) {
	if !simName.MatchString(addr) {
		return nil, fmt.Errorf("bad sim address %q", addr)
	}
	var d net.Dialer
	return d.DialContext(ctx, "unix", filepath.Join(r.dir, addr+".sock"))
}

// --- an in-memory radio for unit tests, with links that can be cut

// Air connects in-memory radios. Two radios can reach each other only
// while they are linked.
type Air struct {
	mu        sync.Mutex
	listeners map[string]*airListener
	links     map[[2]string]bool
	// DialDelay is how long a failed dial takes (a real page timeout is
	// about five seconds).
	DialDelay time.Duration
}

// NewAir returns an empty air.
func NewAir() *Air {
	return &Air{listeners: map[string]*airListener{}, links: map[[2]string]bool{}}
}

func pair(a, b string) [2]string {
	if a > b {
		a, b = b, a
	}
	return [2]string{a, b}
}

// Link puts a and b in range of each other.
func (a *Air) Link(x, y string) {
	a.mu.Lock()
	a.links[pair(x, y)] = true
	a.mu.Unlock()
}

// Cut takes a and b out of range.
func (a *Air) Cut(x, y string) {
	a.mu.Lock()
	delete(a.links, pair(x, y))
	a.mu.Unlock()
}

// Radio returns the radio with address addr.
func (a *Air) Radio(addr string) Radio { return &airRadio{air: a, addr: addr} }

type airRadio struct {
	air  *Air
	addr string
}

func (r *airRadio) Addr() string { return r.addr }

func (r *airRadio) Listen() (net.Listener, error) {
	l := &airListener{addr: r.addr, conns: make(chan net.Conn), done: make(chan struct{})}
	r.air.mu.Lock()
	r.air.listeners[r.addr] = l
	r.air.mu.Unlock()
	return l, nil
}

func (r *airRadio) Dial(ctx context.Context, addr string) (net.Conn, error) {
	r.air.mu.Lock()
	l, linked := r.air.listeners[addr], r.air.links[pair(r.addr, addr)]
	delay := r.air.DialDelay
	r.air.mu.Unlock()
	if l == nil || !linked {
		select {
		case <-time.After(delay):
		case <-ctx.Done():
		}
		return nil, fmt.Errorf("bluetooth: %s out of range", addr)
	}
	mine, theirs := net.Pipe()
	select {
	case l.conns <- theirs:
		return mine, nil
	case <-l.done:
		return nil, errors.New("bluetooth: connection refused")
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

type airListener struct {
	addr  string
	conns chan net.Conn
	once  sync.Once
	done  chan struct{}
}

func (l *airListener) Accept() (net.Conn, error) {
	select {
	case c := <-l.conns:
		return c, nil
	case <-l.done:
		return nil, net.ErrClosed
	}
}

func (l *airListener) Close() error {
	l.once.Do(func() { close(l.done) })
	return nil
}

func (l *airListener) Addr() net.Addr { return btAddr(l.addr) }
