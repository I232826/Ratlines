package onion

import (
	"context"
	"crypto/ecdh"
	"crypto/ed25519"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net"
	"sync"
	"time"
)

// Command is what the client asks a relay at the end of its circuit.
type Command struct {
	Cmd     string `json:"cmd"`               // "extend", "serve" or "connect"
	To      string `json:"to,omitempty"`      // extend: the next relay's address
	Service string `json:"service,omitempty"` // serve/connect: the service key (Ed25519, hex)
	At      int64  `json:"at,omitempty"`      // serve: now
	Sig     []byte `json:"sig,omitempty"`     // serve: by the service key over ServeMessage
}

// ServeMessage is what a service signs to wait at relay (its static key).
func ServeMessage(relay []byte, at int64) []byte {
	m := append([]byte("ratlines-onion-serve\x00"), relay...)
	return binary.BigEndian.AppendUint64(m, uint64(at))
}

type reply struct {
	OK    bool   `json:"ok"`
	Error string `json:"error,omitempty"`
	Event string `json:"event,omitempty"` // to a waiting service: "client"
}

func send(s *Stream, v any) error {
	raw, _ := json.Marshal(v)
	return s.WriteFrame(raw)
}

func recv(s *Stream, v any) error {
	f, err := s.ReadFrame()
	if err != nil {
		return err
	}
	return json.Unmarshal(f, v)
}

// Relay forwards circuits and is a meeting point for hidden services.
type Relay struct {
	Key    *ecdh.PrivateKey
	Dial   func(ctx context.Context, addr string) (net.Conn, error)
	Logger *slog.Logger

	mu      sync.Mutex
	waiting map[string][]*Stream // service → circuits it keeps here
}

// Serve accepts links on l until it closes.
func (r *Relay) Serve(l net.Listener) error {
	for {
		c, err := l.Accept()
		if err != nil {
			return err
		}
		go r.handle(c)
	}
}

func (r *Relay) handle(c net.Conn) {
	c.SetDeadline(time.Now().Add(30 * time.Second))
	s, err := Server(c, r.Key)
	if err != nil {
		c.Close()
		return
	}
	var cmd Command
	if err := recv(s, &cmd); err != nil {
		c.Close()
		return
	}
	switch cmd.Cmd {
	case "extend":
		next, err := r.Dial(context.Background(), cmd.To)
		if err != nil {
			send(s, reply{Error: "can't reach the next relay"})
			c.Close()
			return
		}
		c.SetDeadline(time.Time{})
		send(s, reply{OK: true})
		pipe(s, next) // the next hop's handshake and everything after
	case "serve":
		key, err := hex.DecodeString(cmd.Service)
		if err != nil || len(key) != ed25519.PublicKeySize || time.Since(time.Unix(cmd.At, 0)).Abs() > 5*time.Minute ||
			!ed25519.Verify(key, ServeMessage(r.Key.PublicKey().Bytes(), cmd.At), cmd.Sig) {
			send(s, reply{Error: "not signed by that service"})
			c.Close()
			return
		}
		c.SetDeadline(time.Time{})
		r.mu.Lock()
		if r.waiting == nil {
			r.waiting = map[string][]*Stream{}
		}
		if len(r.waiting[cmd.Service]) >= 8 {
			r.mu.Unlock()
			send(s, reply{Error: "enough circuits waiting"})
			c.Close()
			return
		}
		r.waiting[cmd.Service] = append(r.waiting[cmd.Service], s)
		r.mu.Unlock()
		send(s, reply{OK: true})
	case "connect":
		r.mu.Lock()
		var svc *Stream
		if q := r.waiting[cmd.Service]; len(q) > 0 {
			svc, r.waiting[cmd.Service] = q[0], q[1:]
		}
		r.mu.Unlock()
		if svc == nil {
			send(s, reply{Error: "that service isn't waiting here"})
			c.Close()
			return
		}
		c.SetDeadline(time.Time{})
		if send(svc, reply{OK: true, Event: "client"}) != nil {
			send(s, reply{Error: "the service went away"})
			c.Close()
			return
		}
		send(s, reply{OK: true})
		pipe(s, svc) // the end-to-end handshake and everything after
	default:
		c.Close()
	}
}

// pipe copies both ways until either side ends.
func pipe(a, b io.ReadWriteCloser) {
	done := make(chan struct{}, 2)
	go func() { io.Copy(a, b); done <- struct{}{} }()
	go func() { io.Copy(b, a); done <- struct{}{} }()
	<-done
	a.Close()
	b.Close()
}

// Hop is one relay of a circuit.
type Hop struct {
	Name string
	Addr string // host:port on the mesh
	Key  *ecdh.PublicKey
}

// Build makes a circuit through path; the last hop is where commands go.
func Build(ctx context.Context, dial func(ctx context.Context, addr string) (net.Conn, error), path []Hop) (*Stream, error) {
	if len(path) == 0 {
		return nil, errors.New("onion: an empty path")
	}
	c, err := dial(ctx, path[0].Addr)
	if err != nil {
		return nil, err
	}
	if d, ok := ctx.Deadline(); ok {
		c.SetDeadline(d)
	}
	s, err := Client(c, path[0].Key)
	if err != nil {
		c.Close()
		return nil, err
	}
	for _, h := range path[1:] {
		if err := send(s, Command{Cmd: "extend", To: h.Addr}); err != nil {
			c.Close()
			return nil, err
		}
		var rp reply
		if err := recv(s, &rp); err != nil || !rp.OK {
			c.Close()
			return nil, errors.New("onion: a relay couldn't extend: " + rp.Error)
		}
		inner, err := Client(s, h.Key)
		if err != nil {
			c.Close()
			return nil, err
		}
		inner.closer = c
		s = inner
	}
	c.SetDeadline(time.Time{})
	return s, nil
}
