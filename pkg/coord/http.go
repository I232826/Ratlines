package coord

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"strconv"
	"sync"
	"time"

	"github.com/I232826/ratlines/pkg/cert"
	"github.com/I232826/ratlines/pkg/energy"
	"github.com/I232826/ratlines/pkg/netmark"
	"github.com/I232826/ratlines/pkg/relay"
	"github.com/I232826/ratlines/pkg/roles"
)

// Announcement is a node telling the coordinator where it can currently
// be reached. An optional Cert field carries the device certificate for
// storage — the coordinator verifies it and keeps the metadata.
type Announcement struct {
	Name      string `json:"name"`
	PublicKey string `json:"public_key"`
	// Endpoint is an explicit host:port the node wants peers to use
	// (e.g. a port forward). Leave empty to let the coordinator use the
	// address it observes the announcement coming from, with ListenPort.
	Endpoint string `json:"endpoint,omitempty"`
	// ListenPort is the node's WireGuard UDP port, combined with the
	// observed source IP when Endpoint is empty. Most home NATs keep the
	// source port for UDP, so this is the node's public endpoint.
	ListenPort int `json:"listen_port,omitempty"`
	// LocalEndpoints are the node's LAN host:port addresses, for peers
	// behind the same NAT.
	LocalEndpoints []string          `json:"local_endpoints,omitempty"`
	Cert           *cert.Certificate `json:"cert,omitempty"`
	// Upkeep is this machine's current-month upkeep statement, if it
	// measures one (pkg/energy).
	Upkeep *energy.Statement `json:"upkeep,omitempty"`
	// Presence: a resource's machine reports local input and its owner's
	// offer (resources.go).
	Presence *Presence `json:"presence,omitempty"`
	// Activity: a gateway reports when each user (mesh IP) last moved
	// traffic through its shares, for idle release.
	Activity map[string]time.Time `json:"activity,omitempty"`
	// Offers are what this machine's owner offers from it, and to whom
	// (roles/grant.go). Nil: the agent doesn't say (left as it was).
	Offers *Offers `json:"offers,omitempty"`
	// OnionKey: this device relays for onion routing with this key.
	OnionKey string `json:"onion_key,omitempty"`
}

// Offers is one machine's offered shares and its grants for them.
type Offers struct {
	Netshares []roles.Netshare `json:"netshares"`
	Grants    []roles.Grant    `json:"grants"`
	// Resources are this machine itself, shared by its owner (a gaming PC).
	Resources []roles.Resource `json:"resources,omitempty"`
	// Handouts are this machine's own, never announced: job exits for its
	// owner's sandboxes on other hosts (COMPUTE.md).
	Handouts []roles.Handout `json:"-"`
	// Holds: who has the machine's own resources now, as the machine
	// itself decides in decentralized mode (a coordinator decides itself).
	Holds []roles.Hold `json:"holds,omitempty"`
}

// maxLocalEndpoints caps what a node may announce, so a misbehaving
// node can't bloat everyone's state.
const maxLocalEndpoints = 8

// observedEndpoint is the endpoint the coordinator records for an
// announcement: the node's explicit one if given, otherwise the source
// IP of the request plus the announced WireGuard port.
func observedEndpoint(a Announcement, remoteAddr string) string {
	if a.Endpoint != "" {
		return a.Endpoint
	}
	if a.ListenPort <= 0 || a.ListenPort > 65535 {
		return ""
	}
	host, _, err := net.SplitHostPort(remoteAddr)
	if err != nil {
		return ""
	}
	return net.JoinHostPort(host, strconv.Itoa(a.ListenPort))
}

// validLocalEndpoints keeps only well-formed literal ip:port entries.
func validLocalEndpoints(in []string) []string {
	var out []string
	for _, ep := range in {
		if len(out) == maxLocalEndpoints {
			break
		}
		if _, err := netip.ParseAddrPort(ep); err == nil {
			out = append(out, ep)
		}
	}
	return out
}

// HTTPSource fetches network state from a central coordinator over
// HTTP. The coordinator returns only the devices this node is allowed
// to see, so filtering is enforced server-side rather than trusted to
// the client.
type HTTPSource struct {
	baseURL    string
	deviceName string
	token      string
	client     *http.Client

	// Optional per-device auth: requests are signed with signer and
	// carry deviceCert (see deviceauth.go).
	deviceCert *cert.Certificate
	signer     *cert.SigningIdentity
}

// SetDeviceAuth makes the source sign every request as this device, so
// the coordinator can authenticate it individually instead of trusting
// a shared token.
func (h *HTTPSource) SetDeviceAuth(deviceCert cert.Certificate, signer *cert.SigningIdentity) {
	h.deviceCert = &deviceCert
	h.signer = signer
}

// NewHTTPSource returns a Source that talks to the coordinator at
// baseURL on behalf of deviceName.
func NewHTTPSource(baseURL, deviceName, token string) *HTTPSource {
	return &HTTPSource{
		baseURL:    baseURL,
		deviceName: deviceName,
		token:      token,
		client:     &http.Client{Timeout: 10 * time.Second, Transport: markedTransport()},
	}
}

// Fetch retrieves this device's filtered view of the network.
func (h *HTTPSource) Fetch(ctx context.Context) (Network, error) {
	u := fmt.Sprintf("%s/v1/network?device=%s", h.baseURL, url.QueryEscape(h.deviceName))
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return Network{}, err
	}
	if err := h.auth(req, nil); err != nil {
		return Network{}, err
	}

	resp, err := h.client.Do(req)
	if err != nil {
		return Network{}, fmt.Errorf("coord: fetch network: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return Network{}, fmt.Errorf("coord: fetch network: unexpected status %s", resp.Status)
	}

	var n Network
	if err := json.NewDecoder(resp.Body).Decode(&n); err != nil {
		return Network{}, fmt.Errorf("coord: decode network: %w", err)
	}
	return n, nil
}

// Request sends an authenticated request to the coordinator (path
// includes /v1/... and any query) and returns the response.
func (h *HTTPSource) Request(ctx context.Context, method, path string, body []byte) (*http.Response, error) {
	var rd io.Reader
	if body != nil {
		rd = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, h.baseURL+path, rd)
	if err != nil {
		return nil, err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if err := h.auth(req, body); err != nil {
		return nil, err
	}
	return h.client.Do(req)
}

// PeerRequest sends a request signed as this device to another device's
// API (url is absolute). Only the device signature goes along, never the
// coordinator's token.
func (h *HTTPSource) PeerRequest(ctx context.Context, method, url string, body []byte) (*http.Response, error) {
	if h.deviceCert == nil || h.signer == nil {
		return nil, errors.New("coord: this device has no certificate to sign with")
	}
	var rd io.Reader
	if body != nil {
		rd = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, url, rd)
	if err != nil {
		return nil, err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if err := SignRequest(req, body, *h.deviceCert, h.signer); err != nil {
		return nil, err
	}
	return h.client.Do(req)
}

// SignPeer signs req (with body) as this device, for another device's API.
func (h *HTTPSource) SignPeer(req *http.Request, body []byte) error {
	if h.deviceCert == nil || h.signer == nil {
		return errors.New("coord: this device has no certificate to sign with")
	}
	return SignRequest(req, body, *h.deviceCert, h.signer)
}

// Sign signs msg with this device's signing key (nil without one).
func (h *HTTPSource) Sign(msg []byte) []byte {
	if h.signer == nil {
		return nil
	}
	return ed25519.Sign(h.signer.Private, msg)
}

// DeviceCert is this device's certificate, if it signs its requests.
func (h *HTTPSource) DeviceCert() *cert.Certificate { return h.deviceCert }

// Authorize adds this source's credentials (token and/or device
// signature) to a body-less request, e.g. the relay connection.
func (h *HTTPSource) Authorize(req *http.Request) error {
	return h.auth(req, nil)
}

// BaseURL is the coordinator address this source talks to.
func (h *HTTPSource) BaseURL() string { return h.baseURL }

// DeviceName is the device this source acts as.
func (h *HTTPSource) DeviceName() string { return h.deviceName }

// FetchAdmin retrieves the full, unfiltered network state. It needs
// admin rights: the admin token, or device auth with CapAdmin.
func (h *HTTPSource) FetchAdmin() (Network, error) {
	req, err := http.NewRequest(http.MethodGet, h.baseURL+"/v1/admin/network", nil)
	if err != nil {
		return Network{}, err
	}
	if err := h.auth(req, nil); err != nil {
		return Network{}, err
	}
	resp, err := h.client.Do(req)
	if err != nil {
		return Network{}, fmt.Errorf("coord: fetch admin network: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return Network{}, fmt.Errorf("coord: fetch admin network: %s (this needs a device with admin rights)", resp.Status)
	}
	var n Network
	return n, json.NewDecoder(resp.Body).Decode(&n)
}

// Announce tells the coordinator this node's current endpoint.
func (h *HTTPSource) Announce(ctx context.Context, a Announcement) error {
	if a.Cert == nil && h.deviceCert != nil {
		a.Cert = h.deviceCert
	}
	body, err := json.Marshal(a)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, h.baseURL+"/v1/announce", bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	if err := h.auth(req, body); err != nil {
		return err
	}

	resp, err := h.client.Do(req)
	if err != nil {
		return fmt.Errorf("coord: announce: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("coord: announce: unexpected status %s", resp.Status)
	}
	return nil
}

func (h *HTTPSource) auth(req *http.Request, body []byte) error {
	if h.token != "" {
		req.Header.Set("Authorization", "Bearer "+h.token)
	}
	if h.signer != nil && h.deviceCert != nil {
		return SignRequest(req, body, *h.deviceCert, h.signer)
	}
	return nil
}

// Server is the central coordinator: it holds the authoritative network
// state and serves each node only the slice of it that node's roles
// permit.
//
// Authentication supports two modes:
//   - Bearer token: a shared secret (simple but doesn't distinguish devices).
//   - Certificate: the client sends a device certificate in the
//     X-Device-Cert header; the server verifies it against trust anchors
//     and ensures the requested device name matches the cert. This
//     binds each request to a specific device identity.
//
// Both can be active simultaneously; a request passes if either succeeds.
type Server struct {
	mu         sync.RWMutex
	net        Network
	token      string
	anchors    *cert.TrustAnchors
	statePath  string
	upkeep     map[string]energy.Statement // by host device name
	presence   map[string]Presence         // by device name
	activity   map[string]time.Time        // by mesh IP
	holdSince  map[string]time.Time        // by booking ID
	pairs      pairSlots
	onion      onionDir
	attests    map[string]map[string]attestation // device → attester → what it saw
	fed        *FederationConfig
	fedImports map[string]FedExport
	lastSeen   map[string]time.Time
	// restoredAt restarts a device's dead-man's switch on restore
	// without faking a check-in in lastSeen.
	restoredAt map[string]time.Time
	certs      map[string]*cert.Certificate

	replays ReplayCache
	relay   *relay.Hub

	chat       *ChatState
	sseClients map[chan Event]struct{}
	sseMu      sync.Mutex
}

// NewServer returns a coordinator serving the given initial state.
// Pass an empty token to disable bearer auth. Pass nil anchors to
// disable cert auth. At least one should be set. statePath is the
// path to the network state JSON file (used by the admin save endpoint).
func NewServer(n Network, token, statePath string) *Server {
	s := &Server{
		net:        n,
		token:      token,
		statePath:  statePath,
		upkeep:     map[string]energy.Statement{},
		presence:   map[string]Presence{},
		activity:   map[string]time.Time{},
		holdSince:  map[string]time.Time{},
		lastSeen:   make(map[string]time.Time),
		restoredAt: make(map[string]time.Time),
		certs:      make(map[string]*cert.Certificate),
		sseClients: make(map[chan Event]struct{}),
	}
	if statePath != "" {
		s.loadLastSeen()
		s.loadChat()
	}
	s.initChat()
	s.relay = relay.NewHub(s.relayAllowed, nil)
	return s
}

// Event is a server-sent event pushed to SSE clients.
type Event struct {
	Type string `json:"type"`
	Data any    `json:"data,omitempty"`
}

func (s *Server) broadcast(e Event) {
	s.sseMu.Lock()
	defer s.sseMu.Unlock()
	for ch := range s.sseClients {
		select {
		case ch <- e:
		default:
		}
	}
}

func (s *Server) addSSEClient(ch chan Event) {
	s.sseMu.Lock()
	s.sseClients[ch] = struct{}{}
	s.sseMu.Unlock()
}

func (s *Server) removeSSEClient(ch chan Event) {
	s.sseMu.Lock()
	delete(s.sseClients, ch)
	s.sseMu.Unlock()
}

// SaveLastSeen persists the lastSeen map and chat state to disk. Call on shutdown.
func (s *Server) SaveLastSeen() {
	s.saveLastSeen()
	s.saveChat()
}

func (s *Server) lastSeenPath() string {
	if s.statePath == "" {
		return ""
	}
	return s.statePath + ".lastseen"
}

func (s *Server) loadLastSeen() {
	p := s.lastSeenPath()
	if p == "" {
		return
	}
	raw, err := os.ReadFile(p)
	if err != nil {
		return
	}
	var m map[string]time.Time
	if json.Unmarshal(raw, &m) == nil {
		s.lastSeen = m
	}
}

func (s *Server) saveLastSeen() {
	p := s.lastSeenPath()
	if p == "" {
		return
	}
	s.mu.RLock()
	data, err := json.Marshal(s.lastSeen)
	s.mu.RUnlock()
	if err != nil {
		return
	}
	tmp := p + ".tmp"
	if err := os.WriteFile(tmp, data, 0o644); err != nil {
		return
	}
	os.Rename(tmp, p)
}

// Cert returns the stored certificate for a device, if any.
func (s *Server) Cert(name string) (*cert.Certificate, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	c, ok := s.certs[name]
	return c, ok
}

// SetTrustAnchors enables certificate-based authentication on the
// coordinator. Devices must present a valid cert in the X-Device-Cert
// header.
func (s *Server) SetTrustAnchors(ta cert.TrustAnchors) {
	s.anchors = &ta
	s.mu.RLock()
	for _, x := range s.net.Successions {
		cert.Accept(x, ta)
	}
	s.mu.RUnlock()
}

// Network returns the current unfiltered state.
func (s *Server) Network() Network {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.net
}

// SetNetwork replaces the authoritative state.
func (s *Server) SetNetwork(n Network) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.net = n
}

// Revoke marks a public key untrusted. Nodes drop the peer as soon as
// they next fetch state.
func (s *Server) Revoke(publicKey string) {
	s.mu.Lock()
	changed := !s.net.IsRevoked(publicKey)
	if changed {
		s.net.Revoked = append(s.net.Revoked, publicKey)
	}
	s.mu.Unlock()
	if changed {
		s.persist()
	}
}

// Handler returns the coordinator's HTTP routes.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/v1/network", s.handleNetwork)
	mux.HandleFunc("/v1/announce", s.handleAnnounce)
	mux.HandleFunc("/v1/panic", s.handlePanic)
	mux.HandleFunc("/v1/quarantine-self", s.handleQuarantineSelf)
	mux.HandleFunc("/v1/upkeep", s.handleUpkeep)
	mux.HandleFunc("/v1/resources", s.handleResources)
	mux.HandleFunc("/v1/pair", s.handlePair)
	mux.HandleFunc("/v1/register", s.handleRegister)
	mux.HandleFunc("/v1/succession", s.handleSuccession)
	mux.HandleFunc("/v1/pair/", s.handlePair)
	mux.HandleFunc("/v1/lost", s.handleLost)
	mux.HandleFunc("/v1/lost/", s.handleLost)
	mux.HandleFunc("/v1/beacon/", s.handleBeacon)
	mux.HandleFunc("/v1/owner-certs/", s.handleVerify)
	mux.HandleFunc("/v1/verifications", s.handleVerify)
	mux.HandleFunc("/v1/verifications/", s.handleVerify)
	mux.HandleFunc("/v1/agreements", s.handleVerify)
	mux.HandleFunc("/v1/agreements/", s.handleVerify)
	mux.HandleFunc("/v1/openings", s.handleVerify)
	mux.HandleFunc("/v1/openings/", s.handleVerify)
	mux.HandleFunc("/v1/onion/", s.handleOnion)
	mux.HandleFunc("/v1/attest", s.handleAttest)
	mux.HandleFunc("/v1/federation/export", s.handleFederationExport)
	mux.HandleFunc("/v1/credits", s.handleCredits)
	mux.HandleFunc("/v1/credits/", s.handleCredits)
	mux.HandleFunc("/v1/alerts", s.handleAlerts)
	mux.HandleFunc("/v1/alerts/", s.handleAlerts)
	mux.HandleFunc("/v1/bookings", s.handleBookings)
	mux.HandleFunc("/v1/bookings/", s.handleBookings)
	mux.HandleFunc("/v1/relay", s.handleRelay)
	mux.Handle("/v1/admin/", s.adminHandler())
	mux.Handle("/v1/admin/rooms", s.chatHandler())
	mux.Handle("/v1/admin/rooms/", s.chatHandler())
	mux.Handle("/v1/admin/chat/", s.chatHandler())
	mux.Handle("/v1/rooms", s.chatHandler())
	mux.Handle("/v1/rooms/", s.chatHandler())
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	})
	return mux
}

// LastSeen returns the last announce timestamp for a device.
func (s *Server) LastSeen(name string) (time.Time, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	t, ok := s.lastSeen[name]
	return t, ok
}

func (s *Server) handleNetwork(w http.ResponseWriter, r *http.Request) {
	device := r.URL.Query().Get("device")
	if device == "" {
		http.Error(w, "missing device parameter", http.StatusBadRequest)
		return
	}
	if !s.authorized(r, device) {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}

	s.mu.RLock()
	filtered := FilterFor(s.federated(), device)
	s.mu.RUnlock()

	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(filtered)
}

func (s *Server) handleAnnounce(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	// Read the body once and hand authorization a fresh copy: a signed
	// device request is verified over the exact body bytes.
	raw, err := io.ReadAll(io.LimitReader(r.Body, maxSignedBody))
	if err != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	var a Announcement
	if err := json.Unmarshal(raw, &a); err != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	r.Body = io.NopCloser(bytes.NewReader(raw))

	if !s.authorized(r, a.Name) {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	for i, d := range s.net.Devices {
		if d.Name != a.Name {
			continue
		}
		if a.PublicKey != "" && d.PublicKey != a.PublicKey {
			http.Error(w, "public key mismatch", http.StatusForbidden)
			return
		}
		endpoint := observedEndpoint(a, r.RemoteAddr)
		if endpoint != "" {
			s.net.Devices[i].Endpoint = endpoint
		}
		s.net.Devices[i].LocalEndpoints = validLocalEndpoints(a.LocalEndpoints)
		s.lastSeen[a.Name] = time.Now()
		if a.Cert != nil && s.anchors != nil {
			if err := a.Cert.Verify(*s.anchors); err == nil && a.Cert.Name == a.Name {
				s.certs[a.Name] = a.Cert
				// The owner comes from the (owner-signed) certificate.
				if a.Cert.Owner != "" {
					s.net.Devices[i].Owner, s.net.Devices[i].OwnerName = a.Cert.Owner, a.Cert.OwnerName
				}
				s.net.Devices[i].Mobile = a.Cert.Mobile
			}
		}
		if s.net.Devices[i].OnionKey != a.OnionKey && (a.OnionKey == "" || len(a.OnionKey) == 64) {
			s.net.Devices[i].OnionKey = a.OnionKey
			go s.saveState()
		}
		if a.Upkeep != nil && energy.ValidMonth(a.Upkeep.Month) {
			s.upkeep[a.Name] = *a.Upkeep
		}
		if a.Activity != nil && !s.gatewaysResource(a.Name) {
			a.Activity = nil // only a resource's gateway speaks for its users
		}
		if len(a.Activity) > 256 {
			a.Activity = nil
		}
		s.notePresence(a.Name, a.Presence, a.Activity, time.Now())
		if a.Offers != nil && s.mergeOffers(a.Name, *a.Offers) {
			go s.saveState()
			defer s.broadcast(Event{Type: "offers", Data: map[string]string{"name": a.Name}})
		}
		if s.refreshHolds(time.Now()) {
			defer s.broadcast(Event{Type: "holds"})
		}
		s.broadcast(Event{Type: "announce", Data: map[string]string{"name": a.Name, "endpoint": s.net.Devices[i].Endpoint}})
		w.WriteHeader(http.StatusOK)
		return
	}
	http.Error(w, "unknown device", http.StatusNotFound)
}

// authorized checks that r may act on behalf of deviceName: the admin
// token (or dev mode), or a signed request from that very device. See
// deviceauth.go.
func (s *Server) authorized(r *http.Request, deviceName string) bool {
	p, err := s.principal(r)
	return err == nil && (p.admin || p.device == deviceName)
}

// markedTransport marks the coordinator connection (pkg/netmark), so it
// bypasses an exit this device sends its internet traffic through.
func markedTransport() *http.Transport {
	t := http.DefaultTransport.(*http.Transport).Clone()
	t.DialContext = netmark.Dialer(10*time.Second, 30*time.Second).DialContext
	return t
}
