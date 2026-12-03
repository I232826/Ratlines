package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/I232826/Ratlines/pkg/cert"
	"github.com/I232826/Ratlines/pkg/node"
	"github.com/I232826/Ratlines/pkg/p2p"
	"github.com/I232826/Ratlines/pkg/roles"
)

// An owner's way out to the internet is their network, not one device:
// an ordered list of exits (devices of theirs, or others' exits shared
// with them), shared among all their devices. Containers of theirs use
// the first of those that's online, and move to the next when it goes.

// OwnerSettings are what all of an owner's devices go by; the newest
// change wins.
type OwnerSettings struct {
	// Exits, in order: device names (the owner's own, or others' that
	// share an exit with them).
	Exits []string `json:"exits"`
	// Quiet: others aren't shown whether the owner's devices are on
	// (servers and meeting points are there for others: they're shown).
	Quiet bool `json:"quiet,omitempty"`
	// QuietDevices: a device of theirs that goes its own way, by name:
	// "hide" or "show" (no entry: like the rest).
	QuietDevices map[string]string `json:"quiet_devices,omitempty"`
	Updated      time.Time         `json:"updated"`
}

// Settings keeps them on this device and in step with the owner's others.
type Settings struct {
	Dir      string
	Siblings *Siblings

	mu sync.Mutex
}

func (s *Settings) path() string { return filepath.Join(s.Dir, "owner-settings.json") }

// Get is the settings as this device has them.
func (s *Settings) Get() OwnerSettings {
	s.mu.Lock()
	defer s.mu.Unlock()
	var o OwnerSettings
	if raw, err := os.ReadFile(s.path()); err == nil {
		json.Unmarshal(raw, &o)
	}
	if o.Exits == nil {
		o.Exits = []string{}
	}
	return o
}

func (s *Settings) put(o OwnerSettings) error {
	raw, _ := json.MarshalIndent(o, "", "  ")
	return os.WriteFile(s.path(), raw, 0o600)
}

var deviceNameRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,62}$`)

// Set changes them (from this device's app); the owner's other devices
// pick it up.
func (s *Settings) Set(o OwnerSettings) error {
	for _, e := range o.Exits {
		if !deviceNameRE.MatchString(e) {
			return errors.New("exits are device names")
		}
	}
	o.Exits = slices.Compact(o.Exits)
	o.Updated = time.Now().UTC()
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.put(o)
}

// Run keeps in step with the owner's other devices.
func (s *Settings) Run(ctx context.Context) {
	if s.Siblings == nil {
		return
	}
	s.Siblings.Share("/v1/sibling/settings", func() any { return s.Get() })
	// A phone of the owner's says whether it hides that it's on: its own
	// choice, which it can't spread itself (devices take settings from
	// stationary machines).
	s.Siblings.Answer("/v1/sibling/quiet/", func(device, way string) any {
		if way == "rest" {
			way = ""
		}
		if err := s.setQuiet(device, way); err != nil {
			return map[string]string{"error": err.Error()}
		}
		return map[string]bool{"ok": true}
	})
	t := time.NewTicker(20 * time.Second)
	defer t.Stop()
	for {
		s.Siblings.EachStationary(ctx, "/v1/sibling/settings", func(_ string, raw json.RawMessage) {
			var theirs OwnerSettings
			if json.Unmarshal(raw, &theirs) != nil {
				return
			}
			if mine := s.Get(); theirs.Updated.After(mine.Updated) {
				s.mu.Lock()
				s.put(theirs)
				s.mu.Unlock()
			}
		})
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// --- exits handing out ways out

// ExitService lets this device be the way out for containers of its
// owner's, and of people it shares an exit with: it hands each a
// WireGuard way out (a job exit) of its own.
type ExitService struct {
	Offers   *Offers
	Siblings *Siblings
}

// Start answers on the siblings' port (to its owner's devices and to
// those it shares an exit with).
func (e *ExitService) Start() {
	e.Siblings.Open("/v1/exit/handout/", e.handout)
	e.Siblings.Open("/v1/exit/release/", e.release)
}

// may: the owner's own devices, or a device that may use an exit share of
// this machine.
func (e *ExitService) may(c *cert.Certificate) bool {
	if c.Owner != "" && c.Owner == e.Siblings.owner() {
		return true
	}
	nw := e.Siblings.N.Network()
	self := e.Siblings.N.Status().Name
	d, ok := nw.Device(c.Name)
	if !ok {
		return false
	}
	me, _ := nw.Device(self)
	for _, sh := range nw.Policy.Netshares {
		if sh.Via == self && sh.Kind == roles.ShareExit && nw.Policy.ShareUsable(sh, d.Member(), me.Owner) {
			return true
		}
	}
	return false
}

var handoutNameRE = regexp.MustCompile(`^[a-z0-9-]{1,40}$`)

// maxWaysPerDevice caps the ways out one device may hold here (one per
// container of its owner's), so nobody uses up the addresses.
const maxWaysPerDevice = 16

// JobExitsWithPrefix counts this machine's job exits named so.
func (o *Offers) JobExitsWithPrefix(prefix string) int {
	o.mu.Lock()
	defer o.mu.Unlock()
	n := 0
	for _, h := range o.state.JobExits {
		if strings.HasPrefix(h.Name, prefix) {
			n++
		}
	}
	return n
}

func (e *ExitService) handout(c *cert.Certificate, arg string) (any, int) {
	name, host, _ := strings.Cut(arg, "@")
	if e.Offers == nil {
		return "this device can't be a way out (it doesn't forward)", http.StatusNotFound
	}
	if !e.may(c) {
		return "this machine isn't a way out for you", http.StatusForbidden
	}
	if !handoutNameRE.MatchString(name) {
		return "bad name", http.StatusBadRequest
	}
	full := "x-" + c.Name + "-" + name // per asking device: nobody takes another's
	if len(full) > 64 {
		full = full[:64]
	}
	e.Offers.RemoveJobExit(full) // a fresh one each time it's asked for
	if e.Offers.JobExitsWithPrefix("x-"+c.Name+"-") >= maxWaysPerDevice {
		return fmt.Sprintf("%s has %d ways out here already", c.Name, maxWaysPerDevice), http.StatusTooManyRequests
	}
	je, err := e.Offers.AddJobExit(full)
	if err != nil {
		return err.Error(), http.StatusConflict
	}
	if host != "" && deviceNameRE.MatchString(host) {
		// The machine running the container needs a tunnel to this one.
		e.Offers.SetWayGrant(full, host)
	}
	return je, http.StatusOK
}

func (e *ExitService) release(c *cert.Certificate, name string) (any, int) {
	if e.Offers == nil || !e.may(c) {
		return "no", http.StatusForbidden
	}
	full := "x-" + c.Name + "-" + name
	if len(full) > 64 {
		full = full[:64]
	}
	e.Offers.RemoveJobExit(full)
	e.Offers.SetWayGrant(full, "")
	return map[string]bool{"ok": true}, http.StatusOK
}

// --- asking for ways out

// Ways is how this device gets ways out for its owner's containers.
type Ways struct {
	Logger   *slog.Logger
	N        *node.Node
	Settings *Settings
	Offers   *Offers
	Peer     interface {
		PeerRequest(ctx context.Context, method, url string, body []byte) (*http.Response, error)
	}
}

func (w *Ways) self() string { return w.N.Status().Name }

func (w *Ways) meshIP(dev string) (string, bool) {
	d, ok := w.N.Network().Device(dev)
	return d.MeshIP, ok && d.MeshIP != ""
}

// For is a way out from each exit in the owner's list (in order) that
// answers, named name; with no list, this device's own.
func (w *Ways) For(ctx context.Context, name, host string) ([]JobExit, error) {
	exits := w.Settings.Get().Exits
	if len(exits) == 0 {
		exits = []string{w.self()}
	}
	var out []JobExit
	var lastErr error = errors.New("none of your ways out answered")
	for _, dev := range exits {
		je, err := w.one(ctx, dev, name, host)
		if err != nil {
			lastErr = err
			if w.Logger != nil {
				w.Logger.Warn("a way out didn't answer", "via", dev, "err", err)
			}
			continue
		}
		je.Name = dev // which device it goes through
		out = append(out, je)
	}
	if len(out) == 0 {
		return nil, lastErr
	}
	return out, nil
}

func (w *Ways) one(ctx context.Context, dev, name, host string) (JobExit, error) {
	if dev == w.self() {
		if w.Offers == nil {
			return JobExit{}, errors.New("this device can't be a way out")
		}
		full := "x-" + dev + "-" + name
		w.Offers.RemoveJobExit(full)
		je, err := w.Offers.AddJobExit(full)
		if err == nil && host != "" {
			w.Offers.SetWayGrant(full, host)
		}
		return je, err
	}
	ip, ok := w.meshIP(dev)
	if !ok {
		return JobExit{}, errors.New(dev + " isn't in your view of the network")
	}
	cctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	resp, err := w.Peer.PeerRequest(cctx, http.MethodGet, "http://"+net.JoinHostPort(ip, strconv.Itoa(SiblingPort))+"/v1/exit/handout/"+name+"@"+host, nil)
	if err != nil {
		return JobExit{}, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		var msg string
		json.NewDecoder(resp.Body).Decode(&msg)
		return JobExit{}, errors.New(dev + ": " + msg)
	}
	var je JobExit
	return je, json.NewDecoder(resp.Body).Decode(&je)
}

// Release gives the ways out back.
func (w *Ways) Release(ctx context.Context, name string, devices []string) {
	for _, dev := range devices {
		if dev == w.self() {
			if w.Offers != nil {
				w.Offers.RemoveJobExit("x-" + dev + "-" + name)
				w.Offers.SetWayGrant("x-"+dev+"-"+name, "")
			}
			continue
		}
		if ip, ok := w.meshIP(dev); ok {
			cctx, cancel := context.WithTimeout(ctx, 10*time.Second)
			if resp, err := w.Peer.PeerRequest(cctx, http.MethodGet, "http://"+net.JoinHostPort(ip, strconv.Itoa(SiblingPort))+"/v1/exit/release/"+name, nil); err == nil {
				resp.Body.Close()
			}
			cancel()
		}
	}
}

// Candidates are the devices that could be this owner's way out: their
// own, and others' that share an exit with them.
func (w *Ways) Candidates() any {
	nw := w.N.Network()
	me, _ := nw.Device(w.self())
	type cand struct {
		Name  string `json:"name"`
		Owner string `json:"owner"`
		Mine  bool   `json:"mine"`
	}
	out := []cand{}
	seen := map[string]bool{}
	for _, d := range nw.Devices {
		if me.Owner != "" && d.Owner == me.Owner && !seen[d.Name] {
			seen[d.Name] = true
			out = append(out, cand{d.Name, d.OwnerName, true})
		}
	}
	for _, sh := range nw.Policy.Netshares {
		if sh.Kind != roles.ShareExit || seen[sh.Via] {
			continue
		}
		gw, ok := nw.Device(sh.Via)
		if ok && nw.Policy.ShareUsable(sh, me.Member(), gw.Owner) {
			seen[sh.Via] = true
			out = append(out, cand{gw.Name, gw.OwnerName, false})
		}
	}
	return out
}

// View and Update adapt Settings to the agent API.
func (s *Settings) View() any { return s.Get() }

func (s *Settings) Update(raw json.RawMessage) error {
	o := s.Get() // what isn't named stays
	before := maps.Clone(o.QuietDevices)
	if err := json.Unmarshal(raw, &o); err != nil {
		return err
	}
	// A phone decides for itself only, and its machines take that on.
	if me := s.me(); me != nil && me.Mobile {
		for d, v := range o.QuietDevices {
			if d != me.Name && before[d] != v {
				return errors.New("a phone decides whether it's shown, not whether the others are")
			}
		}
		if way, ok := o.QuietDevices[me.Name]; ok && before[me.Name] != way {
			go func() {
				ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
				defer cancel()
				arg := way
				if arg == "" {
					arg = "rest"
				}
				s.Siblings.EachStationaryAnswer(ctx, "/v1/sibling/quiet/"+arg, func(string, json.RawMessage) {})
			}()
		}
	}
	for d, v := range o.QuietDevices { // "": like the rest again
		switch v {
		case "hide", "show":
		case "":
			delete(o.QuietDevices, d)
		default:
			return errors.New(`a device is "hide", "show" or "" (like the rest)`)
		}
	}
	return s.Set(o)
}

func (s *Settings) me() *cert.Certificate {
	if s.Siblings == nil || s.Siblings.Peer == nil {
		return nil
	}
	return s.Siblings.Peer.DeviceCert()
}

// setQuiet is one device's choice: "hide", "show" or "" (like the rest).
func (s *Settings) setQuiet(device, way string) error {
	if way != "" && way != "hide" && way != "show" {
		return errors.New(`"hide", "show" or "rest"`)
	}
	o := s.Get()
	if o.QuietDevices[device] == way {
		return nil
	}
	if way == "" {
		delete(o.QuietDevices, device)
	} else {
		if o.QuietDevices == nil {
			o.QuietDevices = map[string]string{}
		}
		o.QuietDevices[device] = way
	}
	return s.Set(o)
}

// QuietFor is whether device hides that it's on: its own choice, else
// the owner's for all.
func (o OwnerSettings) QuietFor(device string) bool {
	switch o.QuietDevices[device] {
	case "hide":
		return true
	case "show":
		return false
	}
	return o.Quiet
}

// KeepQuiet has this device go by the owner's Quiet setting (or its own).
func (s *Settings) KeepQuiet(ctx context.Context, g *p2p.Gossip, device string, rs []string, meeting bool) {
	if g == nil {
		return
	}
	shown := meeting || slices.Contains(rs, "server")
	for {
		g.SetQuiet(s.Get().QuietFor(device) && !shown)
		sleepCtx(ctx, 5*time.Second)
		if ctx.Err() != nil {
			return
		}
	}
}

// SetWayGrant announces (host non-empty) or ends the tunnel between this
// machine and the one running a container that goes out through it.
func (o *Offers) SetWayGrant(id, host string) {
	o.mu.Lock()
	defer o.mu.Unlock()
	gid := "way-" + id
	o.state.Grants = slices.DeleteFunc(o.state.Grants, func(g roles.Grant) bool { return g.ID == gid })
	if host != "" {
		o.state.Grants = append(o.state.Grants, roles.Grant{ID: gid, Share: roles.WayShare, To: []string{"device:" + host}})
	}
	o.saveAndSync()
}
