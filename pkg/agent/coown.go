package agent

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/I232826/Ratlines/pkg/agentapi"
	"github.com/I232826/Ratlines/pkg/cert"
	"github.com/I232826/Ratlines/pkg/coord"
	"github.com/I232826/Ratlines/pkg/coown"
	"github.com/I232826/Ratlines/pkg/energy"
	"github.com/I232826/Ratlines/pkg/node"
	"github.com/I232826/Ratlines/pkg/p2p"
	"github.com/I232826/Ratlines/pkg/tpmseal"
)

// CoOwn is co-ownership on this device (pkg/coown has the rules).
//
// On a co-owned machine: it has an identity of its own, whose key only it
// holds. It keeps the list of steps, takes one only if the rules allow it,
// refuses changes nobody decided (Guard), and carries out what was.
//
// On a co-owner's device: it keeps a checked copy of each machine's list,
// signs its owner's steps and delivers them, later if the machine is off.
// Steps are signed on stationary machines (mobile devices look).
type CoOwn struct {
	Dir      string
	N        *node.Node
	Peer     coord.Peer
	Signer   *cert.SigningIdentity
	Anchors  cert.TrustAnchors
	Siblings *Siblings
	Logger   *slog.Logger
	// API is this machine's own agent API (decided actions run on it).
	API http.Handler
	// money is this month's upkeep statement (nil: not measured here).
	money func() *energy.Statement
	// Gossip spreads who co-owns a machine, and cut-offs, network-wide.
	Gossip *p2p.Gossip
	// Base is the first network's state dir, RunDir the control sockets':
	// what's locked is the whole machine, with every network it's in.
	Base, RunDir string

	// Exit restarts the agent.
	Exit func()
	// Invites and Gone: this device's owner's side when another device of
	// theirs becomes co-owned.
	Invites *Invites
	Gone    func(device, owner string)

	keys    keyWatch
	tpmGone int

	mu    sync.Mutex
	tried time.Time     // a new owner key
	list  []coown.Entry // this machine's
	state *coown.State
	local coownLocal
	known map[string]*coownCopy // by the machines' WireGuard keys
}

// coownLocal is what only this machine keeps about its co-ownership.
type coownLocal struct {
	OpenUntil time.Time         `json:"open_until,omitzero"` // it may be founded until then
	Done      map[string]string `json:"done,omitempty"`      // decisions carried out: "" or what went wrong
	// Own: it's its owner's own device still; it takes an identity of its
	// own once everyone signed (coownown.go). Wait: what it waits for.
	Own     bool   `json:"own,omitempty"`
	Wait    string `json:"wait,omitempty"`
	Rekeyed bool   `json:"rekeyed,omitempty"` // no copy of its key from before counts
	Tries   int    `json:"tries,omitempty"`
}

// coownCopy is a co-owner's copy of a machine's list.
type coownCopy struct {
	Device  string            `json:"device"`
	Machine string            `json:"machine"`
	Key     string            `json:"key"` // the machine's signing key
	List    []coown.Entry     `json:"list"`
	Waiting []coown.Op        `json:"waiting,omitempty"` // steps not delivered yet
	Refused []string          `json:"refused,omitempty"` // why some didn't count
	Seen    time.Time         `json:"seen"`
	state   *coown.State      `json:"-"`
	Cert    cert.Certificate  `json:"cert"`
	Own     bool              `json:"own,omitempty"`
	Wait    string            `json:"wait,omitempty"`
	Money   *energy.Statement `json:"money,omitempty"`
	// The last proof of its seal: when, and what was wrong ("": nothing).
	Asked  time.Time `json:"-"`
	Proved time.Time `json:"proved,omitzero"`
	Bad    string    `json:"bad,omitempty"`
}

// CoOwned is one machine, as the app shows it (GET /coown).
type CoOwned struct {
	Device  string            `json:"device"`
	Machine string            `json:"machine"`
	Here    bool              `json:"here,omitempty"` // this machine
	Open    time.Time         `json:"open_until,omitzero"`
	Seen    time.Time         `json:"seen,omitzero"`
	Me      string            `json:"me,omitempty"`
	State   *coown.State      `json:"state,omitempty"`
	Total   int64             `json:"total"`
	Need    map[string]string `json:"need,omitempty"` // by proposal
	Overdue []string          `json:"overdue,omitempty"`
	Done    map[string]string `json:"done,omitempty"`
	// Own: it's still someone's own device; Wait: what it waits for before
	// it takes an identity of its own.
	Own     bool     `json:"own,omitempty"`
	Wait    string   `json:"wait,omitempty"`
	Waiting int      `json:"waiting,omitempty"`
	Refused []string `json:"refused,omitempty"`
	// Alerts are about its seal; Sealed: "" (no), "tpm", or "watched" (no
	// TPM: nothing proves it); Proved: when it last proved its state.
	Alerts []SealAlert `json:"alerts,omitempty"`
	// Cut: a co-owner cut it off in the whole network.
	Cut    *CoOwnCut `json:"cut,omitempty"`
	Sealed string    `json:"sealed,omitempty"`
	Proved time.Time `json:"proved,omitzero"`
	// Money is this month's upkeep, as the machine measures it.
	Money *energy.Statement `json:"money,omitempty"`
}

// CoOwnCut is a machine's network-wide cut-off.
type CoOwnCut struct {
	By    string `json:"by"` // who
	At    int64  `json:"at"`
	Lifts int    `json:"lifts"` // how many lift it
	Need  int    `json:"need"`
	Mine  bool   `json:"mine,omitempty"` // this device's owner does
}

type coownAnswer struct {
	Money *energy.Statement `json:"money,omitempty"`
	Own   bool              `json:"own,omitempty"`
	Wait  string            `json:"wait,omitempty"`
	Proof *tpmseal.Proof    `json:"proof,omitempty"`
	Cert  *cert.Certificate `json:"cert,omitempty"`
	List  []coown.Entry     `json:"list,omitempty"`
	Done  map[string]string `json:"done,omitempty"`
	Error string            `json:"error,omitempty"`
}

func (c *CoOwn) machine() string { return c.N.Status().PublicKey }

func (c *CoOwn) read(name string, v any) bool {
	raw, err := os.ReadFile(filepath.Join(c.Dir, name))
	return err == nil && json.Unmarshal(raw, v) == nil
}

func (c *CoOwn) write(name string, v any) error {
	raw, err := json.Marshal(v)
	if err != nil {
		return err
	}
	return writeFileAtomic(filepath.Join(c.Dir, name), raw, 0o600)
}

// Load reads what this device keeps. A machine's own list that doesn't
// check out is an error: the machine doesn't run as if nobody decided
// anything.
func (c *CoOwn) Load() error {
	c.known = map[string]*coownCopy{}
	c.state = coown.NewState(c.machine())
	c.read("coown-local.json", &c.local)
	if c.local.Done == nil {
		c.local.Done = map[string]string{}
	}
	p := filepath.Join(c.Dir, "coown.json")
	if raw, err := os.ReadFile(p); err == nil {
		if err := json.Unmarshal(raw, &c.list); err != nil {
			return fmt.Errorf("%s: %w", p, err)
		}
		s, err := coown.Replay(c.machine(), c.Signer.PublicKeyHex(), c.list)
		if err != nil {
			return fmt.Errorf("%s: %w", p, err)
		}
		c.state = s
	} else if !os.IsNotExist(err) {
		return err
	}
	c.read("coown-known.json", &c.known)
	for k, m := range c.known {
		s, err := coown.Replay(m.Machine, m.Key, m.List)
		if err != nil {
			c.Logger.Warn("co-ownership", "machine", m.Device, "err", err)
			delete(c.known, k)
			continue
		}
		m.state = s
	}
	return nil
}

// Start answers co-owners and keeps up.
func (c *CoOwn) Start(ctx context.Context) {
	c.lock()
	c.Siblings.Open("/v1/open/coown/list/", func(from *cert.Certificate, _ string) (any, int) { return c.giveList(from) })
	c.Siblings.Open("/v1/open/coown/op/", c.takeOp)
	c.Siblings.Open("/v1/open/coown/prove/", c.prove)
	c.Siblings.Open("/v1/open/coown/give/", c.giveBack)
	c.startOwn()
	c.Siblings.CoOwner, c.Siblings.CoOwns = c.Is, c.Owns
	go func() {
		t := time.NewTicker(10 * time.Second)
		defer t.Stop()
		for i := 0; ; i++ {
			c.becomeOwn(ctx)
			c.takenBack(ctx)
			c.retire()
			c.carryOut(ctx)
			c.keepSeal()
			c.keepRolls()
			c.sync(ctx, i%6 == 0)
			select {
			case <-ctx.Done():
				return
			case <-t.C:
			}
		}
	}()
}

// Is reports whether owner co-owns this machine.
func (c *CoOwn) Is(owner string) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.state.Is(owner)
}

// Owns reports whether this device's owner co-owns the machine with that
// key, as far as this device knows.
func (c *CoOwn) Owns(publicKey string) bool {
	me := c.Peer.DeviceCert()
	c.mu.Lock()
	defer c.mu.Unlock()
	m := c.known[publicKey]
	return m != nil && me != nil && m.state.Is(me.Owner)
}

// MeasuresUpkeep has its upkeep statement shown to the co-owners.
func (c *CoOwn) MeasuresUpkeep(f func() *energy.Statement) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.money = f
}

// Members are this machine's co-owners (none: it isn't co-owned).
func (c *CoOwn) Members() []string {
	var out []string
	for id := range c.Shares() {
		out = append(out, id)
	}
	slices.Sort(out)
	return out
}

// Shares are this machine's co-owners and their shares (parts of 1).
func (c *CoOwn) Shares() map[string]float64 {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := map[string]float64{}
	if !c.state.Active || c.state.Ended != "" || c.local.Own {
		return out
	}
	var total int64
	for _, m := range c.state.Members {
		total += m.Basis
	}
	for _, m := range c.state.Members {
		if total > 0 {
			out[m.Owner] = float64(m.Basis) / float64(total)
		} else {
			out[m.Owner] = 1 / float64(len(c.state.Members))
		}
	}
	return out
}

// CutOff reports whether a co-owner cut this machine off.
func (c *CoOwn) CutOff() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.Gossip != nil {
		if me := c.Peer.DeviceCert(); me != nil {
			if _, ok := c.Gossip.OwnerCut(me.Owner); ok {
				return true
			}
		}
	}
	return c.state.Active && c.state.Cut != ""
}

func (c *CoOwn) active() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.state.Active && c.state.Ended == ""
}

// --- the machine

// involved: who sees a machine's list.
func involved(s *coown.State, owner string) bool {
	if owner == "" || s.Charter == nil {
		return false
	}
	in := func(l []coown.Member) bool {
		return slices.ContainsFunc(l, func(m coown.Member) bool { return m.Owner == owner })
	}
	_, asked := s.Invited[owner]
	return s.Is(owner) || in(s.Former) || asked || owner == s.NeutralID || owner == s.Charter.Neutral && !s.Active ||
		!s.Active && slices.ContainsFunc(s.Charter.Founders, func(f coown.Founder) bool { return f.Owner == owner })
}

// moneyNow is this month's upkeep (it asks for the shares: not while c.mu
// is held).
func (c *CoOwn) moneyNow() *energy.Statement {
	c.mu.Lock()
	f := c.money
	c.mu.Unlock()
	if f == nil {
		return nil
	}
	return f()
}

func (c *CoOwn) giveList(from *cert.Certificate) (any, int) {
	money := c.moneyNow()
	c.mu.Lock()
	defer c.mu.Unlock()
	if !involved(c.state, from.Owner) {
		return coownAnswer{Error: "not a co-owner"}, http.StatusForbidden
	}
	return coownAnswer{Money: money, Cert: c.Peer.DeviceCert(), List: c.list, Done: c.local.Done, Own: c.local.Own, Wait: c.local.Wait}, http.StatusOK
}

func (c *CoOwn) takeOp(from *cert.Certificate, arg string) (any, int) {
	raw, err := base64.RawURLEncoding.DecodeString(arg)
	var op coown.Op
	if err != nil || json.Unmarshal(raw, &op) != nil {
		return coownAnswer{Error: "that step can't be read"}, http.StatusBadRequest
	}
	if op.Cert.Owner != from.Owner {
		return coownAnswer{Error: "a step comes from its owner's devices"}, http.StatusForbidden
	}
	if err := c.take(op); err != nil {
		return coownAnswer{Error: err.Error()}, http.StatusConflict
	}
	return c.giveList(from)
}

// take checks a step against the rules, and adds it to the list.
func (c *CoOwn) take(op coown.Op) error {
	if err := op.Cert.Verify(c.Anchors); err != nil {
		return errors.New("the step's signer isn't known here")
	}
	if op.Cert.Mobile {
		return errors.New("mobile devices don't decide about machines")
	}
	nw := c.N.Network()
	if nw.IsCutOff(op.Cert.PublicKey) {
		return errors.New("the step's signer is cut off")
	}
	me := c.Peer.DeviceCert()
	c.mu.Lock()
	defer c.mu.Unlock()
	if op.Kind == coown.Found {
		var ch coown.Charter
		json.Unmarshal(op.Body, &ch)
		switch {
		case ch.Neutral == "" && len(c.people(me, nw)) > 2:
			return errors.New("there are others in the network: one of them, who isn't an owner, settles disputes")
		case !c.state.Active && time.Now().After(c.local.OpenUntil):
			return errors.New("on the machine itself, allow it to be co-owned first")
		case c.local.Own && !slices.ContainsFunc(ch.Founders, func(f coown.Founder) bool { return f.Owner == me.Owner }):
			return errors.New("its owner is one of those who own it then")
		case !c.local.Own && (slices.ContainsFunc(ch.Founders, func(f coown.Founder) bool { return f.Owner == me.Owner }) || ch.Neutral == me.Owner):
			return errors.New("the machine isn't one of its owners")
		}
		if c.local.Own {
			at := time.Now()
			return c.append(op, at)
		}
		var let []string
		if c.read("invited-owners.json", &let) && len(let) > 0 {
			return errors.New("its identity let people into the network: one to co-own hasn't")
		}
		for _, d := range nw.Devices {
			if d.Owner == me.Owner && d.Name != me.Name && !nw.IsCutOff(d.PublicKey) {
				return fmt.Errorf("its identity has another device (%s): a co-owned machine is alone in its own", d.Name)
			}
		}
	}
	return c.append(op, time.Now())
}

// people are those in the network, as far as this machine knows, switched
// off ones too: not the machine's own identity (when it has one).
func (c *CoOwn) people(me *cert.Certificate, nw coord.Network) map[string]bool {
	out := map[string]bool{}
	for _, d := range nw.Devices {
		out[d.Owner] = true
	}
	if seenBook != nil {
		for _, d := range seenBook.All() {
			out[d.Owner] = true
		}
	}
	delete(out, "")
	if !c.local.Own {
		delete(out, me.Owner)
	}
	for o := range out { // other co-owned machines aren't people
		if c.Gossip != nil && len(c.Gossip.Rolls(o)) > 0 {
			delete(out, o)
		}
	}
	return out
}

// append adds a step to the list, if the rules allow it. Callers hold c.mu.
func (c *CoOwn) append(op coown.Op, at time.Time) error {
	e := coown.Append(c.list, op, at, c.Signer)
	if err := c.state.Apply(op, time.UnixMilli(e.At)); err != nil {
		return err
	}
	if err := c.write("coown.json", append(slices.Clone(c.list), e)); err != nil {
		// Not kept: it didn't happen.
		c.state, _ = coown.Replay(c.machine(), c.Signer.PublicKeyHex(), c.list)
		return errors.New("the machine couldn't keep that step")
	}
	c.list = append(c.list, e)
	c.lock()
	c.Logger.Info("co-ownership", "step", op.Kind, "by", op.Cert.OwnerName)
	return nil
}

func lockFile(base string) string { return filepath.Join(base, "coown.lock") }

// lock keeps the mark that this machine is co-owned, for all its agents
// (the file names the network whose agent keeps the list).
func (c *CoOwn) lock() {
	have := c.state.Active && c.state.Ended == ""
	raw, err := os.ReadFile(lockFile(c.Base))
	switch {
	case have && err != nil:
		err = os.WriteFile(lockFile(c.Base), []byte(c.Dir), 0o600)
	case !have && err == nil && string(raw) == c.Dir:
		err = os.Remove(lockFile(c.Base))
	default:
		return
	}
	if err != nil {
		c.Logger.Warn("co-ownership", "err", err)
	}
}

type decidedKey struct{}

// DecidedHeader marks a decided action handed to the machine's first
// network's agent (it counts from root only).
const DecidedHeader = "X-Ratlines-Decided"

// everyday are the changes co-owning leaves to whoever uses the machine.
var everyday = []string{"/bookings", "/jobs", "/containers", "/play", "/rooms", "/autopanic/cancel", "/credits", "/coown", "/seen", "/inventory"}

// Guard refuses a change on a co-owned machine that nobody decided.
func (c *CoOwn) Guard(r *http.Request) error {
	if r.Method == http.MethodGet || r.Method == http.MethodHead || r.Context().Value(decidedKey{}) != nil {
		return nil
	}
	fromRoot := r.Header.Get(DecidedHeader) != "" && agentapi.PeerUID(r.Context()) == 0
	if fromRoot && r.Method == http.MethodPost && (r.URL.Path == "/identity/new-owner-key" || r.URL.Path == "/coown/become-own") {
		return nil // handed over by the first network's agent
	}
	if !c.active() {
		// Another of this machine's agents keeps the list, if any does.
		if raw, err := os.ReadFile(lockFile(c.Base)); err != nil || string(raw) == c.Dir {
			return nil
		}
		if fromRoot {
			return nil
		}
	}
	if r.URL.Path != "/play/setup" {
		for _, p := range everyday {
			if r.URL.Path == p || strings.HasPrefix(r.URL.Path, p+"/") {
				return nil
			}
		}
	}
	return errors.New("this machine is co-owned: its co-owners decide that together")
}

// Decided marks a request as one the co-owners (or the rules) allow.
func Decided(r *http.Request) *http.Request {
	return r.WithContext(context.WithValue(r.Context(), decidedKey{}, true))
}

// carryOut does what was decided and isn't done yet, each once.
func (c *CoOwn) carryOut(ctx context.Context) {
	c.mu.Lock()
	c.state.Advance(time.Now())
	var todo []*coown.Open
	for _, o := range c.state.Proposals {
		if _, done := c.local.Done[o.ID]; o.State == "passed" && !done && (o.Proposal.What == coown.Do || o.Proposal.What == coown.Wipe) {
			todo = append(todo, o)
		}
	}
	rekey := c.state.Active && !c.local.Own && !c.local.Rekeyed && c.local.Tries < 10 && time.Since(c.tried) > time.Minute
	c.mu.Unlock()
	if rekey {
		c.rekey(ctx)
	}
	for _, o := range todo {
		act := o.Proposal.Do
		if o.Proposal.What == coown.Wipe {
			act = &coown.Action{Method: http.MethodPost, Path: "/panic", First: true}
		}
		// Noted first: a restart in the middle (an update) isn't repeated.
		c.note(o.ID, "")
		err := c.act(ctx, *act)
		if err != nil {
			c.note(o.ID, err.Error())
		}
		c.Logger.Info("co-ownership: decided together", "what", act.Method+" "+act.Path, "err", err)
	}
}

// rekey replaces this machine's owner key once it's co-owned: whoever had
// a copy from before can't act for it.
func (c *CoOwn) rekey(ctx context.Context) {
	c.mu.Lock()
	c.tried = time.Now()
	c.local.Tries++
	c.write("coown-local.json", c.local)
	c.mu.Unlock()
	old, err := cert.LoadOwnerIdentity(c.Dir)
	if err == nil {
		err = c.act(ctx, coown.Action{Method: http.MethodPost, Path: "/identity/new-owner-key", First: true})
	}
	if err == nil {
		// The first network's agent hands it to the others.
		if now, lerr := cert.LoadOwnerIdentity(c.Dir); lerr != nil || now.Cert.Key == old.Cert.Key {
			err = errors.New("it isn't certified in the network the co-owners are in yet")
		}
	}
	if err != nil {
		c.Logger.Warn("co-ownership: a new owner key for this machine", "err", err)
		return
	}
	c.mu.Lock()
	c.local.Rekeyed = true
	c.write("coown-local.json", c.local)
	c.mu.Unlock()
}

// act does what was decided, on this machine's own API.
func (c *CoOwn) act(ctx context.Context, a coown.Action) error {
	if a.First && c.Dir != c.Base {
		hc := http.Client{Timeout: 5 * time.Minute, Transport: &http.Transport{
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				return (&net.Dialer{}).DialContext(ctx, "unix", filepath.Join(c.RunDir, "agent.sock"))
			}}}
		req, err := http.NewRequestWithContext(ctx, a.Method, "http://agent"+a.Path, bytes.NewReader(a.Body))
		if err != nil {
			return err
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set(DecidedHeader, "1")
		resp, err := hc.Do(req)
		if err != nil {
			return err
		}
		defer resp.Body.Close()
		if resp.StatusCode >= 300 {
			msg, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
			return errors.New(strings.TrimSpace(string(msg)))
		}
		return nil
	}
	req, err := http.NewRequestWithContext(ctx, a.Method, "http://agent"+a.Path, bytes.NewReader(a.Body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	c.API.ServeHTTP(w, Decided(req))
	if w.Code >= 300 {
		return errors.New(strings.TrimSpace(w.Body.String()))
	}
	return nil
}

func (c *CoOwn) note(id, result string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.local.Done[id] = result
	if err := c.write("coown-local.json", c.local); err != nil {
		c.Logger.Warn("co-ownership", "err", err)
	}
}

// Allow lets this machine be founded as co-owned for a day (on the machine).
// (own: as its owner's own device, which takes an identity of its own.)
func (c *CoOwn) Allow(on, own bool) error {
	if me := c.Peer.DeviceCert(); me == nil || me.Mobile {
		return errors.New("a mobile device isn't co-owned")
	}
	if on && own {
		if err := c.canBecomeOwn(); err != nil {
			return err
		}
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.state.Active {
		return errors.New("this machine is co-owned already")
	}
	c.local.Own, c.local.Wait = on && own, ""
	c.local.OpenUntil = time.Time{}
	if on {
		c.local.OpenUntil = time.Now().Add(24 * time.Hour)
	}
	return c.write("coown-local.json", c.local)
}

// --- a co-owner's device

func (c *CoOwn) ask(ctx context.Context, d coord.Device, path string) (coownAnswer, int, error) {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	var a coownAnswer
	resp, err := c.Peer.PeerRequest(ctx, http.MethodGet, "http://"+net.JoinHostPort(d.MeshIP, strconv.Itoa(SiblingPort))+"/v1/open/coown/"+path, nil)
	if err != nil {
		return a, 0, err
	}
	defer resp.Body.Close()
	json.NewDecoder(io.LimitReader(resp.Body, 32<<20)).Decode(&a)
	return a, resp.StatusCode, nil
}

// sync fetches the lists of the machines this device's owner co-owns, and
// delivers steps that waited; all: look for new ones too.
func (c *CoOwn) sync(ctx context.Context, all bool) {
	me := c.Peer.DeviceCert()
	if me == nil || me.Owner == "" {
		return
	}
	nw := c.N.Network()
	for _, d := range nw.Devices {
		if d.Owner == "" || d.PublicKey == me.PublicKey || d.Mobile || d.MeshIP == "" || nw.IsCutOff(d.PublicKey) {
			continue
		}
		c.mu.Lock()
		m := c.known[d.PublicKey]
		var waiting []coown.Op
		if m != nil {
			waiting = slices.Clone(m.Waiting)
		}
		c.mu.Unlock()
		if m == nil && !all {
			continue
		}
		for _, op := range waiting {
			c.deliver(ctx, d, op)
		}
		if a, status, err := c.ask(ctx, d, "list/"); err == nil && status == http.StatusOK {
			c.keep(d, a)
			c.checkProof(ctx, d)
		}
	}
}

// keep checks a machine's answer and keeps it.
func (c *CoOwn) keep(d coord.Device, a coownAnswer) {
	if a.Cert == nil || a.Cert.Verify(c.Anchors) != nil || a.Cert.PublicKey != d.PublicKey {
		return
	}
	s, err := coown.Replay(d.PublicKey, a.Cert.SigningKey, a.List)
	if err != nil {
		c.Logger.Warn("co-ownership", "machine", d.Name, "err", err)
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	m := c.known[d.PublicKey]
	if m == nil {
		m = &coownCopy{Machine: d.PublicKey, Key: a.Cert.SigningKey}
		c.known[d.PublicKey] = m
	}
	// It may only go on from what this device has seen.
	for i := range m.List {
		if m.Key != a.Cert.SigningKey || i >= len(a.List) || a.List[i].Hash() != m.List[i].Hash() {
			c.Logger.Warn("co-ownership: the machine shows another past than before", "machine", d.Name)
			m.Refused = addOnce(m.Refused, d.Name+" shows another past than before")
			return
		}
	}
	m.Own, m.Wait, m.Money = a.Own, a.Wait, a.Money
	m.Device, m.List, m.state, m.Cert, m.Seen = d.Name, a.List, s, *a.Cert, time.Now().UTC()
	c.write("coown-known.json", c.known)
}

func addOnce(l []string, s string) []string {
	if slices.Contains(l, s) {
		return l
	}
	return append(l, s)
}

// deliver hands a waiting step to its machine.
func (c *CoOwn) deliver(ctx context.Context, d coord.Device, op coown.Op) error {
	raw, _ := json.Marshal(op)
	a, status, err := c.ask(ctx, d, "op/"+base64.RawURLEncoding.EncodeToString(raw))
	if err != nil {
		return err // it waits
	}
	c.mu.Lock()
	if m := c.known[d.PublicKey]; m != nil {
		m.Waiting = slices.DeleteFunc(m.Waiting, func(o coown.Op) bool { return o.ID() == op.ID() })
		if status != http.StatusOK && a.Error != "" && a.Error != "that step was taken already" {
			m.Refused = addOnce(m.Refused, op.Kind+": "+a.Error)
		}
		c.write("coown-known.json", c.known)
	}
	c.mu.Unlock()
	if status != http.StatusOK {
		if a.Error == "" {
			a.Error = d.Name + " doesn't know co-ownership: update it first"
		}
		return errors.New(a.Error)
	}
	c.keep(d, a)
	return nil
}

// Step signs a step of this device's owner and delivers it.
func (c *CoOwn) Step(ctx context.Context, device, kind string, body json.RawMessage) (any, error) {
	me := c.Peer.DeviceCert()
	switch {
	case me == nil || me.Owner == "":
		return nil, errors.New("this device has no identity")
	case me.Mobile:
		return nil, errors.New("mobile devices don't decide about machines: do it on one of your computers")
	case kind == "lift":
		return c.lift(device, me)
	case kind == coown.CutOff:
		// In the whole network, whatever the machine itself does.
		if v, done, err := c.cutOff(device, me, body); done {
			return v, err
		}
	}
	d, ok := c.N.Network().Device(device)
	c.mu.Lock()
	if !ok { // off, or out of sight
		for _, m := range c.known {
			if m.Device == device {
				d, ok = coord.Device{Name: device, PublicKey: m.Machine}, true
			}
		}
	}
	m := c.known[d.PublicKey]
	c.mu.Unlock()
	if !ok {
		return nil, notThere(device, me.Owner, "no machine called "+device)
	}
	if len(body) == 0 {
		body = json.RawMessage("null")
	}
	op, err := coown.NewOp(d.PublicKey, kind, body, time.Now(), *me, c.Signer)
	if err != nil {
		return nil, err
	}
	if d.PublicKey == me.PublicKey { // this very machine
		if err := c.take(op); err != nil {
			return nil, err
		}
		return map[string]any{"id": op.ID(), "delivered": true}, nil
	}
	if d.MeshIP != "" {
		err := c.deliver(ctx, d, op)
		if err == nil {
			return map[string]any{"id": op.ID(), "delivered": true}, nil
		}
		var ne net.Error
		if !errors.As(err, &ne) && !errors.Is(err, context.DeadlineExceeded) {
			return nil, err
		}
	}
	if m == nil {
		return nil, fmt.Errorf("%s can't be reached", device)
	}
	// Checked here against what's known; it counts once the machine took it.
	c.mu.Lock()
	defer c.mu.Unlock()
	if s, err := coown.Replay(m.Machine, m.Key, m.List); err == nil {
		if err := s.Apply(op, time.Now()); err != nil {
			return nil, err
		}
	}
	m.Waiting = append(m.Waiting, op)
	if err := c.write("coown-known.json", c.known); err != nil {
		return nil, err
	}
	return map[string]any{"id": op.ID(), "delivered": false}, nil
}

// View is every co-owned machine this device knows (GET /coown).
func (c *CoOwn) View() any {
	me := ""
	if dc := c.Peer.DeviceCert(); dc != nil {
		me = dc.Owner
	}
	now := time.Now()
	fill := func(v CoOwned, s *coown.State) CoOwned {
		if s == nil || s.Charter == nil {
			return v
		}
		s.Advance(now)
		v.State, v.Total, v.Overdue, v.Need = s, s.Total(), s.Overdue(now), map[string]string{}
		for _, o := range s.Proposals {
			v.Need[o.ID] = coown.Need(o.Proposal)
		}
		if s.Seal != nil {
			var m sealMeasure
			json.Unmarshal(s.Seal.Measure, &m)
			if v.Sealed = "watched"; m.TPM != nil {
				v.Sealed = "tpm"
			}
		}
		return v
	}
	money := c.moneyNow()
	c.mu.Lock()
	defer c.mu.Unlock()
	out := []CoOwned{}
	if c.state.Charter != nil || now.Before(c.local.OpenUntil) {
		v := CoOwned{Device: c.N.Status().Name, Machine: c.machine(), Here: true, Seen: now.UTC(), Me: me, Done: c.local.Done, Own: c.local.Own, Wait: c.local.Wait}
		v.Money = money
		if !c.state.Active {
			v.Open = c.local.OpenUntil
		}
		out = append(out, fill(v, c.state))
	}
	for _, m := range c.known {
		v := fill(CoOwned{Device: m.Device, Machine: m.Machine, Seen: m.Seen, Me: me, Waiting: len(m.Waiting), Refused: m.Refused, Proved: m.Proved, Own: m.Own, Wait: m.Wait, Money: m.Money}, m.state)
		v.Cut = c.cutView(m, me)
		v.Alerts = sealAlerts(m.Device, m.state, me, m.Bad, m.Proved, m.Seen, now)
		out = append(out, v)
	}
	slices.SortFunc(out, func(a, b CoOwned) int { return strings.Compare(a.Device, b.Device) })
	// Copied while held: the states go on changing.
	raw, _ := json.Marshal(out)
	return json.RawMessage(raw)
}

var _ agentapi.CoOwnControl = (*CoOwn)(nil)
