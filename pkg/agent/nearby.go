package agent

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"log/slog"
	"net"
	"sort"
	"strconv"
	"sync"
	"time"

	"github.com/I232826/Ratlines/pkg/agentapi"
	"github.com/I232826/Ratlines/pkg/pair"
)

// Nearby is the owner's side of adding a machine nearby (pkg/pair
// nearby.go): new machines that announce themselves on the local network,
// answered when the owner says so, and added once the owner saw the same
// check on both screens.
type Nearby struct {
	Pairing *Pairing
	Name    string // this device's
	Logger  *slog.Logger

	mu   sync.Mutex
	pc   net.PacketConn
	seen map[string]*nearbyMachine
}

type nearbyMachine struct {
	ann    pair.Announce
	addr   net.Addr
	at     time.Time
	key    *pair.NearbyKey
	check  string
	adding bool
	told   string // what became of it
}

// NearbyView is one of them, as GET /nearby lists it.
type NearbyView struct {
	ID     string `json:"id"`
	Name   string `json:"name"`
	Mobile bool   `json:"mobile,omitempty"`
	Check  string `json:"check,omitempty"`  // once answered: what both screens show
	Adding bool   `json:"adding,omitempty"` // the code is on its way
	State  string `json:"state,omitempty"`
}

// Serve hears new machines until ctx ends.
func (n *Nearby) Serve(ctx context.Context) error {
	pc, err := net.ListenPacket("udp4", net.JoinHostPort("", strconv.Itoa(pair.NearbyPort)))
	if err != nil {
		return err
	}
	n.mu.Lock()
	n.pc, n.seen = pc, map[string]*nearbyMachine{}
	n.mu.Unlock()
	go func() { <-ctx.Done(); pc.Close() }()
	buf := make([]byte, 4096)
	for {
		l, from, err := pc.ReadFrom(buf)
		if err != nil {
			return ctx.Err()
		}
		kind, body := pair.ReadMessage(buf[:l])
		var a pair.Announce
		if kind != "announce" || json.Unmarshal(body, &a) != nil || a.ID == "" || len(a.Key) != 32 || a.Name == "" {
			continue
		}
		n.mu.Lock()
		m := n.seen[a.ID]
		if m == nil {
			m = &nearbyMachine{ann: a}
			n.seen[a.ID] = m
			if n.Logger != nil {
				n.Logger.Info("a machine nearby wants to be added", "name", a.Name)
			}
		}
		if string(m.ann.Key) == string(a.Key) { // the same machine, not one claiming its ID
			m.addr, m.at = from, time.Now()
		}
		n.mu.Unlock()
	}
}

// List is who is nearby now.
func (n *Nearby) List() []NearbyView {
	n.mu.Lock()
	defer n.mu.Unlock()
	out := []NearbyView{}
	for id, m := range n.seen {
		if time.Since(m.at) > 15*time.Second && m.told == "" {
			delete(n.seen, id)
			continue
		}
		if m.told != "" && time.Since(m.at) > 10*time.Minute {
			delete(n.seen, id)
			continue
		}
		out = append(out, NearbyView{ID: id, Name: m.ann.Name, Mobile: m.ann.Mobile, Check: m.check, Adding: m.adding, State: m.told})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

func (n *Nearby) get(id string) (*nearbyMachine, error) {
	m := n.seen[id]
	if m == nil || n.pc == nil {
		return nil, errors.New("that machine isn't nearby anymore")
	}
	return m, nil
}

// Hello answers it: both screens then show the same check.
func (n *Nearby) Hello(id string) (NearbyView, error) {
	if _, err := n.Pairing.owner(); err != nil {
		return NearbyView{}, err
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	m, err := n.get(id)
	if err != nil {
		return NearbyView{}, err
	}
	if m.key == nil {
		k := pair.NewNearbyKey()
		m.key, m.check = &k, k.Check(m.ann.Key)
	}
	if _, err := n.pc.WriteTo(pair.Message("hello", pair.Hello{ID: id, Key: m.key.Public(), From: n.Name}), m.addr); err != nil {
		return NearbyView{}, err
	}
	return NearbyView{ID: id, Name: m.ann.Name, Mobile: m.ann.Mobile, Check: m.check}, nil
}

// Add: the owner saw the same check on both screens. A pairing starts,
// its code goes to the machine (encrypted to its key), and its join is
// approved when it comes.
func (n *Nearby) Add(ctx context.Context, id string) (NearbyView, error) {
	n.mu.Lock()
	m, err := n.get(id)
	if err == nil && m.key == nil {
		err = errors.New("answer it first: then compare what both screens show")
	}
	n.mu.Unlock()
	if err != nil {
		return NearbyView{}, err
	}
	if _, err := n.Pairing.Start(ctx); err != nil {
		return NearbyView{}, err
	}
	code, expires := n.Pairing.current()
	if code == "" {
		return NearbyView{}, errors.New("the pairing didn't start")
	}
	box, err := m.key.SealFor(m.ann.Key, code)
	if err != nil {
		return NearbyView{}, err
	}
	n.mu.Lock()
	m.adding, m.told = true, "joining"
	addr := m.addr
	n.mu.Unlock()
	msg := pair.Message("code", pair.Sealed{ID: id, Box: box})
	for i := 0; i < 3; i++ { // it's UDP: a few times
		n.pc.WriteTo(msg, addr)
	}
	go n.approve(m, expires)
	return NearbyView{ID: id, Name: m.ann.Name, Mobile: m.ann.Mobile, Check: m.check, Adding: true, State: "joining"}, nil
}

// approve takes the join of the machine that got the code: the owner
// said yes already.
func (n *Nearby) approve(m *nearbyMachine, until time.Time) {
	ctx, cancel := context.WithDeadline(context.Background(), until)
	defer cancel()
	for ctx.Err() == nil {
		if v, ok := n.Pairing.Status(ctx).(PairView); ok {
			if v.Joined != nil {
				_, err := n.Pairing.Approve(ctx, nil, false)
				n.mu.Lock()
				m.told = "added"
				if err != nil {
					m.told = err.Error()
				}
				n.mu.Unlock()
				return
			}
			if !v.Active {
				break
			}
		}
		time.Sleep(time.Second)
	}
	n.mu.Lock()
	if m.told == "joining" {
		m.told = "it didn't join in time"
	}
	n.mu.Unlock()
}

// Dismiss forgets it (it's not one of the owner's).
func (n *Nearby) Dismiss(id string) {
	n.mu.Lock()
	defer n.mu.Unlock()
	delete(n.seen, id)
}

// NearbyID is a fresh announcement's ID.
func NearbyID() string {
	b := make([]byte, 8)
	rand.Read(b)
	return hex.EncodeToString(b)
}

// API is the control API's side.
func (n *Nearby) API() agentapi.NearbyControl { return nearbyAPI{n} }

type nearbyAPI struct{ n *Nearby }

func (a nearbyAPI) List() any                    { return a.n.List() }
func (a nearbyAPI) Hello(id string) (any, error) { return a.n.Hello(id) }
func (a nearbyAPI) Add(ctx context.Context, id string) (any, error) {
	return a.n.Add(ctx, id)
}
func (a nearbyAPI) Dismiss(id string) { a.n.Dismiss(id) }
