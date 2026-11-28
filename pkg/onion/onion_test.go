package onion

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"errors"
	"io"
	"log/slog"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/I232826/ratlines/pkg/cert"
)

type testDir struct {
	mu     sync.Mutex
	relays []Hop
	descs  map[string]Descriptor
}

func (d *testDir) Relays() []Hop { return d.relays }
func (d *testDir) Lookup(_ context.Context, s string) (Descriptor, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if x, ok := d.descs[s]; ok {
		return x, nil
	}
	return Descriptor{}, errors.New("no such service")
}
func (d *testDir) Publish(_ context.Context, x Descriptor) error {
	if err := x.Check(); err != nil {
		return err
	}
	d.mu.Lock()
	d.descs[x.Service] = x
	d.mu.Unlock()
	return nil
}

// spy counts plaintext a relay's connections carry.
type spy struct {
	net.Conn
	seen *bytes.Buffer
	mu   *sync.Mutex
}

func (s spy) Read(p []byte) (int, error) {
	n, err := s.Conn.Read(p)
	s.mu.Lock()
	s.seen.Write(p[:n])
	s.mu.Unlock()
	return n, err
}

func TestHiddenService(t *testing.T) {
	var wire bytes.Buffer
	var wmu sync.Mutex
	dial := func(ctx context.Context, addr string) (net.Conn, error) {
		c, err := (&net.Dialer{}).DialContext(ctx, "tcp", addr)
		if err != nil {
			return nil, err
		}
		return spy{c, &wire, &wmu}, nil
	}
	dir := &testDir{descs: map[string]Descriptor{}}
	for _, name := range []string{"r1", "r2", "r3", "r4", "r5"} {
		k, _ := ecdh.X25519().GenerateKey(rand.Reader)
		l, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { l.Close() })
		r := &Relay{Key: k, Dial: dial, Logger: slog.Default()}
		go r.Serve(l)
		dir.relays = append(dir.relays, Hop{Name: name, Addr: l.Addr().String(), Key: k.PublicKey()})
	}
	// The service: echoes, upper-cased.
	_, sk, _ := ed25519.GenerateKey(nil)
	sv := &Service{Key: sk, Hops: 3, Dir: dir, Dial: dial, Self: "service", Logger: slog.Default(),
		Handle: func(c io.ReadWriteCloser) {
			defer c.Close()
			buf := make([]byte, 64)
			n, _ := c.Read(buf)
			c.Write(bytes.ToUpper(buf[:n]))
		}}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go sv.Run(ctx)
	for i := 0; i < 50; i++ {
		if _, err := dir.Lookup(ctx, sv.Address()); err == nil {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	time.Sleep(500 * time.Millisecond) // circuits waiting at the meeting relay

	for _, hops := range []int{3, 1} {
		dctx, dcancel := context.WithTimeout(ctx, 10*time.Second)
		c, err := Dial(dctx, dir, dial, sv.Address(), hops, "client")
		dcancel()
		if err != nil {
			t.Fatalf("dial (%d hops): %v", hops, err)
		}
		c.Write([]byte("hello hidden service"))
		buf := make([]byte, 64)
		n, err := c.Read(buf)
		if err != nil || string(buf[:n]) != "HELLO HIDDEN SERVICE" {
			t.Fatalf("answer (%d hops): %q %v", hops, buf[:n], err)
		}
		c.Close()
		time.Sleep(300 * time.Millisecond) // a replacement circuit
	}
	wmu.Lock()
	leaked := bytes.Contains(wire.Bytes(), []byte("hello hidden")) || bytes.Contains(wire.Bytes(), []byte("HELLO HIDDEN"))
	wmu.Unlock()
	if leaked {
		t.Fatal("plaintext on the wire")
	}

	// An impostor can't wait for the service, and a wrong address fails.
	_, other, _ := ed25519.GenerateKey(nil)
	bad := Descriptor{Service: sv.Address(), Relay: "r1", RelayKey: "00", At: 1}
	bad.Sign(other)
	if bad.Check() == nil {
		t.Fatal("a descriptor signed by another key passed")
	}
	if _, err := Dial(ctx, dir, dial, "abcd", 3, "client"); err == nil {
		t.Fatal("dialled a malformed address")
	}
}

func TestTokens(t *testing.T) {
	priv, _ := rsa.GenerateKey(rand.Reader, 2048)
	signer, _ := cert.NewSigningIdentity()
	c := cert.Certificate{Name: "client", SigningKey: signer.PublicKeyHex(), Owner: "login:c"}
	g := &Guard{Key: priv, Service: "svc", Allow: func(x cert.Certificate) error {
		if x.Owner != "login:c" {
			return errors.New("no grant")
		}
		return nil
	}}
	served := 0
	h := g.Handle(func(rw io.ReadWriteCloser) { served++; rw.Close() })
	conn := func() net.Conn {
		a, b := net.Pipe()
		go h(b)
		return a
	}
	w := &Wallet{Service: "svc", Cert: c, Sign: func(m []byte) []byte { return ed25519.Sign(signer.Private, m) }}
	if err := w.Fill(conn(), 3); err != nil || w.Count() != 3 {
		t.Fatalf("fill: %v %d", err, w.Count())
	}
	for i := 0; i < 3; i++ {
		if err := w.Use(conn()); err != nil {
			t.Fatalf("use %d: %v", i, err)
		}
	}
	time.Sleep(50 * time.Millisecond)
	if served != 3 || w.Use(conn()) == nil {
		t.Fatalf("served %d; a fourth without tokens must fail", served)
	}
	// Spending the same token twice fails.
	w2 := &Wallet{Service: "svc", Cert: c, Sign: w.Sign}
	w2.Fill(conn(), 1)
	tok := w2.tokens[0]
	w2.Use(conn())
	w2.tokens = append(w2.tokens, tok)
	if w2.Use(conn()) == nil {
		t.Fatal("a token was spent twice")
	}
	// Someone without a grant gets none; a forged request neither.
	eve := &Wallet{Service: "svc", Cert: cert.Certificate{Name: "eve", SigningKey: signer.PublicKeyHex(), Owner: "login:eve"}, Sign: w.Sign}
	if eve.Fill(conn(), 1) == nil {
		t.Fatal("tokens without a grant")
	}
	forged := &Wallet{Service: "svc", Cert: c, Sign: func(m []byte) []byte { return make([]byte, 64) }}
	if forged.Fill(conn(), 1) == nil {
		t.Fatal("tokens for an unsigned request")
	}
}
