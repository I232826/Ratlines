package agent

import (
	"errors"
	"path"
	"slices"
	"strings"

	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"strconv"
	"sync"
	"time"

	"github.com/I232826/Ratlines/pkg/cert"
	"github.com/I232826/Ratlines/pkg/coord"
	"github.com/I232826/Ratlines/pkg/node"
)

// SiblingPort is where an owner's devices talk among themselves, on their
// mesh addresses: what one of them knows that all of them should (invites,
// and the owner's settings for all their devices).
const SiblingPort = 7176

// Siblings is this device among its owner's other devices. It answers
// only them: signed requests from a device of the same owner, certified
// by the network.
type Siblings struct {
	N       *node.Node
	Peer    coord.Peer
	Anchors cert.TrustAnchors
	Logger  *slog.Logger

	mu       sync.Mutex
	handlers map[string]func() any
	raws     map[string]http.HandlerFunc
	asks     map[string]func(device, arg string) any
	opens    map[string]func(c *cert.Certificate, arg string) (any, int)
	replays  coord.ReplayCache
	// stationary are prefixes mobile devices may not ask for.
	stationary []string
	// Manage is this machine's own agent API: the owner's other devices
	// (not phones) configure what it offers through it (manageable).
	Manage http.Handler
	// CoOwns, if set: whether this device's owner co-owns the machine with
	// that key.
	CoOwns func(publicKey string) bool
	// CoOwner, if set: whether someone co-owns this machine (coown.go).
	// They see how it's set up and restart it; changes are decided.
	CoOwner func(owner string) bool
}

// manageable is what the owner may set up on this machine from another
// device of theirs: its offers and who may use them.
func manageable(method, path string) bool {
	switch {
	case method == http.MethodGet && (path == "/offers" || path == "/resources" || path == "/status" || path == "/play/setup" || path == "/meeting-point"):
		return true
	case method == http.MethodPost && path == "/play/setup":
		return true
	case method == http.MethodPut && slices.Contains([]string{"/offers/storage", "/offers/containers", "/offers/play", "/offers/compute", "/meeting-point"}, path):
		return true
	case method == http.MethodPost && (path == "/offers" || path == "/grants"):
		return true
	case method == http.MethodDelete && (strings.HasPrefix(path, "/offers/") || strings.HasPrefix(path, "/grants/")):
		return true
	// The machine itself: autopanic rules, a new certificate (name,
	// roles), restart, update, further networks.
	case method == http.MethodGet && (path == "/machine" || path == "/machine/specs" || path == "/autopanic" || path == "/update"):
		return true
	case method == http.MethodPut && (path == "/machine/autopanic" || path == "/machine/cert" || path == "/coown/open"):
		return true
	case method == http.MethodPost && slices.Contains([]string{"/machine/restart", "/machine/update", "/update", "/machine/networks", "/machine/networks/keys"}, path):
		return true
	case method == http.MethodDelete && strings.HasPrefix(path, "/machine/networks/") && strings.Count(path, "/") == 3:
		return true
	}
	return false
}

// Open serves prefix+arg to any device of the network (not only the
// owner's): fn decides who may, and answers with a status.
func (s *Siblings) Open(prefix string, fn func(c *cert.Certificate, arg string) (any, int)) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.opens == nil {
		s.opens = map[string]func(*cert.Certificate, string) (any, int){}
	}
	s.opens[prefix] = fn
}

// Answer serves prefix+arg to the owner's other devices: fn gets which
// device asks, and arg.
func (s *Siblings) Answer(prefix string, fn func(device, arg string) any) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.asks == nil {
		s.asks = map[string]func(string, string) any{}
	}
	s.asks[prefix] = fn
}

// StationaryOnly keeps prefix from mobile devices (phones, tablets,
// laptops): what they could take there would let them configure or
// certify.
func (s *Siblings) StationaryOnly(prefix string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.stationary = append(s.stationary, prefix)
}

// ShareRaw serves h at path to the owner's other devices (a file, not
// JSON).
func (s *Siblings) ShareRaw(path string, h http.HandlerFunc) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.raws == nil {
		s.raws = map[string]http.HandlerFunc{}
	}
	s.raws[path] = h
}

// Share serves what fn returns at path to the owner's other devices.
func (s *Siblings) Share(path string, fn func() any) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.handlers == nil {
		s.handlers = map[string]func() any{}
	}
	s.handlers[path] = fn
}

func (s *Siblings) owner() string {
	if s.Peer != nil && s.Peer.DeviceCert() != nil {
		return s.Peer.DeviceCert().Owner
	}
	return ""
}

func (s *Siblings) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	c, err := coord.VerifySignedRequest(r, s.Anchors, &s.replays)
	if err != nil {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	me := s.owner()
	nw := s.N.Network()
	d, ok := nw.Device(c.Name)
	if !ok || d.PublicKey != c.PublicKey || nw.IsCutOff(d.PublicKey) {
		http.Error(w, "not a device of this network", http.StatusForbidden)
		return
	}
	s.mu.Lock()
	for prefix, f := range s.opens {
		if arg, ok := strings.CutPrefix(r.URL.Path, prefix); ok {
			s.mu.Unlock()
			v, status := f(c, arg)
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(status)
			json.NewEncoder(w).Encode(v)
			return
		}
	}
	s.mu.Unlock()
	if rest, ok := strings.CutPrefix(r.URL.Path, "/v1/sibling/manage"); ok && c.Owner != me && s.CoOwner != nil && s.Manage != nil && !c.Mobile &&
		path.Clean(rest) == rest && s.CoOwner(c.Owner) && (r.Method == http.MethodGet && manageable(r.Method, rest) || r.Method == http.MethodPost && rest == "/machine/restart") {
		r2 := r.Clone(r.Context())
		r2.URL.Path, r2.URL.RawPath, r2.RequestURI = rest, "", ""
		s.Manage.ServeHTTP(w, Decided(r2))
		return
	}
	if me == "" || c.Owner != me {
		http.Error(w, "only your own devices", http.StatusForbidden)
		return
	}
	if c.Mobile {
		s.mu.Lock()
		for _, p := range s.stationary {
			if strings.HasPrefix(r.URL.Path, p) {
				s.mu.Unlock()
				http.Error(w, "not for mobile devices", http.StatusForbidden)
				return
			}
		}
		s.mu.Unlock()
	}
	if rest, ok := strings.CutPrefix(r.URL.Path, "/v1/sibling/manage"); ok && s.Manage != nil {
		switch {
		case c.Mobile:
			http.Error(w, "your machines don't take configuration from mobile devices", http.StatusForbidden)
		case path.Clean(rest) != rest || !manageable(r.Method, rest):
			http.Error(w, "that isn't configured from other devices", http.StatusForbidden)
		default:
			r2 := r.Clone(r.Context())
			r2.URL.Path, r2.URL.RawPath, r2.RequestURI = rest, "", ""
			s.Logger.Info("configured from another of your devices", "device", c.Name, "what", r.Method+" "+rest)
			s.Manage.ServeHTTP(w, r2)
		}
		return
	}
	s.mu.Lock()
	fn := s.handlers[r.URL.Path]
	if raw := s.raws[r.URL.Path]; raw != nil {
		s.mu.Unlock()
		raw(w, r)
		return
	}
	var ask func(string, string) any
	var arg string
	for prefix, f := range s.asks {
		if a, ok := strings.CutPrefix(r.URL.Path, prefix); ok {
			ask, arg = f, a
		}
	}
	s.mu.Unlock()
	w.Header().Set("Content-Type", "application/json")
	switch {
	case fn != nil:
		json.NewEncoder(w).Encode(fn())
	case ask != nil:
		json.NewEncoder(w).Encode(ask(c.Name, arg))
	default:
		http.Error(w, "not found", http.StatusNotFound)
	}
}

// Serve listens on the mesh address while there is one.
func (s *Siblings) Serve(ctx context.Context) {
	for ctx.Err() == nil {
		ip := s.N.Status().MeshIP
		if ip == "" {
			sleepCtx(ctx, 5*time.Second)
			continue
		}
		l, err := net.Listen("tcp", net.JoinHostPort(ip, strconv.Itoa(SiblingPort)))
		if err != nil {
			sleepCtx(ctx, 10*time.Second)
			continue
		}
		hs := &http.Server{Handler: s, ReadHeaderTimeout: 10 * time.Second}
		go func() { <-ctx.Done(); hs.Close() }()
		hs.Serve(l)
	}
}

// Manage forwards one request to another device of the owner's agent
// API (manageable paths only; that device checks).
func (s *Siblings) ManageRemote(ctx context.Context, device, method, path string, body []byte) (*http.Response, error) {
	me := s.owner()
	nw := s.N.Network()
	d, ok := nw.Device(device)
	switch {
	case me == "" || s.Peer == nil:
		return nil, errors.New("this device has no identity to ask with")
	case !ok:
		return nil, notThere(device, me, device+" isn't one of your machines")
	case d.Owner != me && (s.CoOwns == nil || !s.CoOwns(d.PublicKey)):
		return nil, fmt.Errorf("%s isn't one of your machines", device)
	case d.MeshIP == "" || nw.IsCutOff(d.PublicKey):
		return nil, fmt.Errorf("%s can't be reached", device)
	case s.Peer.DeviceCert() != nil && s.Peer.DeviceCert().Mobile:
		return nil, errors.New("your machines don't take configuration from mobile devices")
	}
	if path == "/machine/update" {
		// It answers once it has the program: over a slow line that takes.
		lctx, cancel := context.WithTimeout(ctx, 10*time.Minute)
		time.AfterFunc(10*time.Minute, cancel)
		ctx = lctx
	}
	resp, err := s.Peer.PeerRequest(ctx, method, "http://"+net.JoinHostPort(d.MeshIP, strconv.Itoa(SiblingPort))+"/v1/sibling/manage"+path, body)
	return resp, reachErr(device, err)
}

// Each calls fn with what every other device of the owner serves at path
// (those that answer).
func (s *Siblings) Each(ctx context.Context, path string, fn func(device string, raw json.RawMessage)) {
	s.each(ctx, path, false, fn)
}

// EachStationary is Each for what changes this device's setup or what it
// would sign: a stationary machine takes it only from the owner's other
// stationary machines (mobile devices never configure); a mobile device
// from any.
func (s *Siblings) EachStationary(ctx context.Context, path string, fn func(device string, raw json.RawMessage)) {
	if s.Peer == nil {
		return
	}
	c := s.Peer.DeviceCert()
	s.each(ctx, path, c != nil && !c.Mobile, fn)
}

// EachStationaryAnswer asks the owner's stationary machines only, from
// whatever device.
func (s *Siblings) EachStationaryAnswer(ctx context.Context, path string, fn func(device string, raw json.RawMessage)) {
	s.each(ctx, path, true, fn)
}

func (s *Siblings) each(ctx context.Context, path string, stationary bool, fn func(device string, raw json.RawMessage)) {
	me, self := s.owner(), s.N.Status().Name
	if me == "" || s.Peer == nil {
		return
	}
	nw := s.N.Network()
	for _, d := range nw.Devices {
		if d.Owner != me || d.Name == self || d.MeshIP == "" || nw.IsCutOff(d.PublicKey) || (stationary && d.Mobile) {
			continue
		}
		cctx, cancel := context.WithTimeout(ctx, 10*time.Second)
		resp, err := s.Peer.PeerRequest(cctx, http.MethodGet, "http://"+net.JoinHostPort(d.MeshIP, strconv.Itoa(SiblingPort))+path, nil)
		if err == nil {
			raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
			resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				fn(d.Name, raw)
			} else {
				s.Logger.Debug("sibling", "device", d.Name, "status", fmt.Sprint(resp.StatusCode))
			}
		}
		cancel()
	}
}
