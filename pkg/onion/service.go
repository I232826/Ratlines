package onion

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"io"
	"log/slog"
	"math/big"
	"net"
	"time"

	"github.com/I232826/Ratlines/pkg/beacon"
)

// Descriptor tells clients where a hidden service waits.
type Descriptor struct {
	Service  string `json:"service"`   // Ed25519 public key, hex: the service's address
	Relay    string `json:"relay"`     // the meeting relay's device name
	RelayKey string `json:"relay_key"` // its onion key, hex
	At       int64  `json:"at"`
	Sig      []byte `json:"sig"`
}

func (d Descriptor) message() []byte {
	m := append([]byte("ratlines-onion-descriptor\x00"+d.Service+"\x00"+d.Relay+"\x00"+d.RelayKey+"\x00"), 0)
	return binary.BigEndian.AppendUint64(m, uint64(d.At))
}

// Sign signs the descriptor with the service key.
func (d *Descriptor) Sign(k ed25519.PrivateKey) { d.Sig = ed25519.Sign(k, d.message()) }

// Check verifies it.
func (d Descriptor) Check() error {
	k, err := hex.DecodeString(d.Service)
	if err != nil || len(k) != ed25519.PublicKeySize || !ed25519.Verify(k, d.message(), d.Sig) {
		return errors.New("onion: descriptor not signed by its service")
	}
	return nil
}

// e2e is the end-to-end handshake between client and service through the
// meeting relay: it authenticates the service by its key.
func e2eClient(rw io.ReadWriter, service ed25519.PublicKey) (*Stream, error) {
	x, err := beacon.X25519Public(service)
	if err != nil {
		return nil, err
	}
	return Client(rw, x)
}

func e2eServer(rw io.ReadWriter, service ed25519.PrivateKey) (*Stream, error) {
	x, err := beacon.X25519Private(service)
	if err != nil {
		return nil, err
	}
	return Server(rw, x)
}

// Directory is what clients and services need from the network.
type Directory interface {
	Relays() []Hop
	Lookup(ctx context.Context, service string) (Descriptor, error)
	Publish(ctx context.Context, d Descriptor) error
}

// Dialer dials relays on the mesh.
type Dialer func(ctx context.Context, addr string) (net.Conn, error)

func pick(relays []Hop, n int, not ...string) ([]Hop, error) {
	pool := []Hop{}
	for _, r := range relays {
		skip := false
		for _, x := range not {
			skip = skip || r.Name == x
		}
		if !skip {
			pool = append(pool, r)
		}
	}
	if len(pool) < n {
		return nil, errors.New("onion: not enough relays in the network")
	}
	out := []Hop{}
	for len(out) < n {
		i, _ := rand.Int(rand.Reader, big.NewInt(int64(len(pool))))
		out = append(out, pool[i.Int64()])
		pool = append(pool[:i.Int64()], pool[i.Int64()+1:]...)
	}
	return out, nil
}

func hopByName(relays []Hop, name string) (Hop, bool) {
	for _, r := range relays {
		if r.Name == name {
			return r, true
		}
	}
	return Hop{}, false
}

// Dial connects to a hidden service through hops relays (the last one
// the service's meeting relay): 3 hide the client well; 1 is the near
// relay for latency (it learns where the client is, the service doesn't).
func Dial(ctx context.Context, dir Directory, dial Dialer, service string, hops int, self string) (io.ReadWriteCloser, error) {
	key, err := hex.DecodeString(service)
	if err != nil || len(key) != ed25519.PublicKeySize {
		return nil, errors.New("onion: that's not a service address")
	}
	d, err := dir.Lookup(ctx, service)
	if err != nil {
		return nil, err
	}
	if d.Check() != nil || d.Service != service {
		return nil, errors.New("onion: bad descriptor")
	}
	relays := dir.Relays()
	rv, ok := hopByName(relays, d.Relay)
	if !ok || hex.EncodeToString(rv.Key.Bytes()) != d.RelayKey {
		return nil, errors.New("onion: the service's meeting relay isn't in the network")
	}
	path, err := pick(relays, max(hops, 1)-1, self, d.Relay)
	if err != nil {
		return nil, err
	}
	s, err := Build(ctx, dial, append(path, rv))
	if err != nil {
		return nil, err
	}
	if err := send(s, Command{Cmd: "connect", Service: service}); err != nil {
		s.Close()
		return nil, err
	}
	var rp reply
	if err := recv(s, &rp); err != nil || !rp.OK {
		s.Close()
		return nil, errors.New("onion: " + rp.Error)
	}
	e, err := e2eClient(s, key)
	if err != nil {
		s.Close()
		return nil, err
	}
	e.closer = s
	return e, nil
}

// Service is a hidden service: it keeps circuits waiting at a meeting
// relay and hands each client's stream to Handle.
type Service struct {
	Key    ed25519.PrivateKey
	Hops   int // per circuit: 3, or 1 for the near relay
	Dir    Directory
	Dial   Dialer
	Self   string // this device's name (never a hop of its own circuits)
	Handle func(io.ReadWriteCloser)
	Logger *slog.Logger
	// Relay, if set, is the meeting relay to use (else one is picked).
	Relay string
}

// Address is the service's address.
func (sv *Service) Address() string {
	return hex.EncodeToString(sv.Key.Public().(ed25519.PublicKey))
}

// Run keeps waiting circuits until ctx ends.
func (sv *Service) Run(ctx context.Context) error {
	addr := sv.Address()
	for ctx.Err() == nil {
		relays := sv.Dir.Relays()
		var rv Hop
		if sv.Relay != "" {
			rv, _ = hopByName(relays, sv.Relay)
		} else if p, err := pick(relays, 1, sv.Self); err == nil {
			rv = p[0]
		}
		if rv.Key == nil {
			sv.Logger.Warn("onion service: no meeting relay yet", "service", addr[:12])
			sleep(ctx, 15*time.Second)
			continue
		}
		d := Descriptor{Service: addr, Relay: rv.Name, RelayKey: hex.EncodeToString(rv.Key.Bytes()), At: time.Now().Unix()}
		d.Sign(sv.Key)
		if err := sv.Dir.Publish(ctx, d); err != nil {
			sv.Logger.Warn("onion service: publishing failed", "err", err)
			sleep(ctx, 15*time.Second)
			continue
		}
		// Keep two circuits waiting; replace each one a client takes.
		done := make(chan error, 2)
		for i := 0; i < 2; i++ {
			go func() { done <- sv.wait(ctx, relays, rv) }()
		}
		failures := 0
		for ctx.Err() == nil && failures < 3 {
			if err := <-done; err != nil {
				failures++
				sv.Logger.Warn("onion service: a waiting circuit failed", "err", err)
				sleep(ctx, 5*time.Second)
			} else {
				failures = 0
			}
			go func() { done <- sv.wait(ctx, relays, rv) }()
		}
	}
	return ctx.Err()
}

// wait builds one circuit to the meeting relay, waits for a client there,
// and hands it over.
func (sv *Service) wait(ctx context.Context, relays []Hop, rv Hop) error {
	path, err := pick(relays, max(sv.Hops, 1)-1, sv.Self, rv.Name)
	if err != nil {
		return err
	}
	bctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	s, err := Build(bctx, sv.Dial, append(path, rv))
	cancel()
	if err != nil {
		return err
	}
	at := time.Now().Unix()
	if err := send(s, Command{Cmd: "serve", Service: sv.Address(), At: at, Sig: ed25519.Sign(sv.Key, ServeMessage(rv.Key.Bytes(), at))}); err != nil {
		s.Close()
		return err
	}
	var rp reply
	if err := recv(s, &rp); err != nil || !rp.OK {
		s.Close()
		return errors.New("onion: the relay wouldn't hold the circuit: " + rp.Error)
	}
	go func() { <-ctx.Done(); s.Close() }()
	// Wait for a client.
	if err := recv(s, &rp); err != nil || rp.Event != "client" {
		s.Close()
		return err
	}
	go func() {
		e, err := e2eServer(s, sv.Key)
		if err != nil {
			s.Close()
			return
		}
		e.closer = s
		sv.Handle(e)
	}()
	return nil
}

func sleep(ctx context.Context, d time.Duration) {
	select {
	case <-ctx.Done():
	case <-time.After(d):
	}
}

// ForwardTo is a Handle that connects each client to a local TCP address.
func ForwardTo(addr string) func(io.ReadWriteCloser) {
	return func(c io.ReadWriteCloser) {
		t, err := net.DialTimeout("tcp", addr, 10*time.Second)
		if err != nil {
			c.Close()
			return
		}
		pipe(c, t)
	}
}
