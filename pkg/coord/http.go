package coord

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"sync"
	"time"
)

// Announcement is a node telling the coordinator where it can currently
// be reached.
type Announcement struct {
	Name      string `json:"name"`
	PublicKey string `json:"public_key"`
	Endpoint  string `json:"endpoint,omitempty"`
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
}

// NewHTTPSource returns a Source that talks to the coordinator at
// baseURL on behalf of deviceName.
func NewHTTPSource(baseURL, deviceName, token string) *HTTPSource {
	return &HTTPSource{
		baseURL:    baseURL,
		deviceName: deviceName,
		token:      token,
		client:     &http.Client{Timeout: 10 * time.Second},
	}
}

// Fetch retrieves this device's filtered view of the network.
func (h *HTTPSource) Fetch(ctx context.Context) (Network, error) {
	u := fmt.Sprintf("%s/v1/network?device=%s", h.baseURL, url.QueryEscape(h.deviceName))
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return Network{}, err
	}
	h.auth(req)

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

// Announce tells the coordinator this node's current endpoint.
func (h *HTTPSource) Announce(ctx context.Context, a Announcement) error {
	body, err := json.Marshal(a)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, h.baseURL+"/v1/announce", bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	h.auth(req)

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

func (h *HTTPSource) auth(req *http.Request) {
	if h.token != "" {
		req.Header.Set("Authorization", "Bearer "+h.token)
	}
}

// Server is the central coordinator: it holds the authoritative network
// state and serves each node only the slice of it that node's roles
// permit.
//
// Authentication is currently a single shared bearer token. This is a
// placeholder for the per-device certificates issued at OIDC enrollment
// (ARCHITECTURE.md §2) — a shared token cannot distinguish one device
// from another, so a node could currently request another device's view
// by passing a different name. Do not treat this as production auth.
type Server struct {
	mu    sync.RWMutex
	net   Network
	token string
}

// NewServer returns a coordinator serving the given initial state.
func NewServer(n Network, token string) *Server {
	return &Server{net: n, token: token}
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
	defer s.mu.Unlock()
	if !s.net.IsRevoked(publicKey) {
		s.net.Revoked = append(s.net.Revoked, publicKey)
	}
}

// Handler returns the coordinator's HTTP routes.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/v1/network", s.handleNetwork)
	mux.HandleFunc("/v1/announce", s.handleAnnounce)
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	})
	return mux
}

func (s *Server) handleNetwork(w http.ResponseWriter, r *http.Request) {
	if !s.authorized(r) {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	device := r.URL.Query().Get("device")
	if device == "" {
		http.Error(w, "missing device parameter", http.StatusBadRequest)
		return
	}

	s.mu.RLock()
	filtered := FilterFor(s.net, device)
	s.mu.RUnlock()

	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(filtered)
}

func (s *Server) handleAnnounce(w http.ResponseWriter, r *http.Request) {
	if !s.authorized(r) {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	var a Announcement
	if err := json.NewDecoder(r.Body).Decode(&a); err != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	for i, d := range s.net.Devices {
		if d.Name != a.Name {
			continue
		}
		// A device may only announce for the key it already holds.
		if a.PublicKey != "" && d.PublicKey != a.PublicKey {
			http.Error(w, "public key mismatch", http.StatusForbidden)
			return
		}
		s.net.Devices[i].Endpoint = a.Endpoint
		w.WriteHeader(http.StatusOK)
		return
	}
	http.Error(w, "unknown device", http.StatusNotFound)
}

func (s *Server) authorized(r *http.Request) bool {
	if s.token == "" {
		return true
	}
	return r.Header.Get("Authorization") == "Bearer "+s.token
}
