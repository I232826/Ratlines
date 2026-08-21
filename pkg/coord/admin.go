package coord

import (
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"ratlines/pkg/roles"
)

func (s *Server) adminHandler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/v1/admin/network", s.handleAdminNetwork)
	mux.HandleFunc("/v1/admin/devices", s.handleAdminDevices)
	mux.HandleFunc("/v1/admin/devices/", s.handleAdminDevice)
	mux.HandleFunc("/v1/admin/policy", s.handleAdminPolicy)
	mux.HandleFunc("/v1/admin/revoked", s.handleAdminRevoked)
	mux.HandleFunc("/v1/admin/revoke", s.handleAdminRevoke)
	mux.HandleFunc("/v1/admin/topology", s.handleAdminTopology)
	mux.HandleFunc("/v1/admin/state/save", s.handleAdminStateSave)
	return mux
}

func (s *Server) adminAuthorized(r *http.Request) bool {
	if s.token == "" && s.anchors == nil {
		return true
	}
	if s.token != "" && r.Header.Get("Authorization") == "Bearer "+s.token {
		return true
	}
	if s.anchors != nil {
		if certHex := r.Header.Get("X-Device-Cert"); certHex != "" {
			var c struct {
				Roles []string `json:"roles"`
			}
			if err := json.Unmarshal([]byte(certHex), &c); err == nil {
				// Only admit certs that carry CapAdmin.
				for _, roleName := range c.Roles {
					if role, ok := s.net.Policy.Lookup(roleName); ok {
						for _, cap := range role.Capabilities {
							if cap == roles.CapAdmin {
								return true
							}
						}
					}
				}
			}
		}
	}
	return false
}

type adminDevice struct {
	Device
	LastSeen *time.Time `json:"last_seen,omitempty"`
	Status   string     `json:"status"`
}

func (s *Server) deviceStatus(name string) (string, *time.Time) {
	t, ok := s.lastSeen[name]
	if !ok {
		return "inactive", nil
	}
	age := time.Since(t)
	var status string
	switch {
	case age < 60*time.Second:
		status = "online"
	case age < 5*time.Minute:
		status = "idle"
	default:
		status = "inactive"
	}
	return status, &t
}

func (s *Server) handleAdminNetwork(w http.ResponseWriter, r *http.Request) {
	if !s.adminAuthorized(r) {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	s.mu.RLock()
	n := s.net
	s.mu.RUnlock()
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(n)
}

func (s *Server) handleAdminDevices(w http.ResponseWriter, r *http.Request) {
	if !s.adminAuthorized(r) {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}

	switch r.Method {
	case http.MethodGet:
		s.mu.RLock()
		devs := make([]adminDevice, len(s.net.Devices))
		for i, d := range s.net.Devices {
			status, lastSeen := s.deviceStatus(d.Name)
			devs[i] = adminDevice{Device: d, LastSeen: lastSeen, Status: status}
		}
		s.mu.RUnlock()
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(devs)

	case http.MethodPost:
		var d Device
		if err := json.NewDecoder(r.Body).Decode(&d); err != nil {
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		if err := d.Validate(); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		s.mu.Lock()
		for _, existing := range s.net.Devices {
			if existing.Name == d.Name {
				s.mu.Unlock()
				http.Error(w, "device already exists", http.StatusConflict)
				return
			}
			if existing.PublicKey == d.PublicKey {
				s.mu.Unlock()
				http.Error(w, "public key already in use", http.StatusConflict)
				return
			}
		}
		for _, roleName := range d.Roles {
			if _, ok := s.net.Policy.Lookup(roleName); !ok {
				s.mu.Unlock()
				http.Error(w, fmt.Sprintf("undefined role %q", roleName), http.StatusBadRequest)
				return
			}
		}
		s.net.Devices = append(s.net.Devices, d)
		s.mu.Unlock()
		w.WriteHeader(http.StatusCreated)

	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

func (s *Server) handleAdminDevice(w http.ResponseWriter, r *http.Request) {
	if !s.adminAuthorized(r) {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}

	name := strings.TrimPrefix(r.URL.Path, "/v1/admin/devices/")
	if name == "" {
		http.Error(w, "missing device name", http.StatusBadRequest)
		return
	}

	switch r.Method {
	case http.MethodGet:
		s.mu.RLock()
		d, ok := s.net.Device(name)
		if !ok {
			s.mu.RUnlock()
			http.Error(w, "not found", http.StatusNotFound)
			return
		}
		status, lastSeen := s.deviceStatus(name)
		s.mu.RUnlock()
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(adminDevice{Device: d, LastSeen: lastSeen, Status: status})

	case http.MethodPut:
		var update Device
		if err := json.NewDecoder(r.Body).Decode(&update); err != nil {
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		s.mu.Lock()
		idx := -1
		for i, d := range s.net.Devices {
			if d.Name == name {
				idx = i
				break
			}
		}
		if idx < 0 {
			s.mu.Unlock()
			http.Error(w, "not found", http.StatusNotFound)
			return
		}
		if update.Roles != nil {
			for _, roleName := range update.Roles {
				if _, ok := s.net.Policy.Lookup(roleName); !ok {
					s.mu.Unlock()
					http.Error(w, fmt.Sprintf("undefined role %q", roleName), http.StatusBadRequest)
					return
				}
			}
			s.net.Devices[idx].Roles = update.Roles
		}
		if update.Endpoint != "" {
			s.net.Devices[idx].Endpoint = update.Endpoint
		}
		if update.MeshIP != "" {
			s.net.Devices[idx].MeshIP = update.MeshIP
		}
		s.mu.Unlock()
		w.WriteHeader(http.StatusOK)

	case http.MethodDelete:
		s.mu.Lock()
		idx := -1
		for i, d := range s.net.Devices {
			if d.Name == name {
				idx = i
				break
			}
		}
		if idx < 0 {
			s.mu.Unlock()
			http.Error(w, "not found", http.StatusNotFound)
			return
		}
		s.net.Devices = append(s.net.Devices[:idx], s.net.Devices[idx+1:]...)
		s.mu.Unlock()
		w.WriteHeader(http.StatusOK)

	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

func (s *Server) handleAdminPolicy(w http.ResponseWriter, r *http.Request) {
	if !s.adminAuthorized(r) {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	s.mu.RLock()
	p := s.net.Policy
	s.mu.RUnlock()
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(p)
}

func (s *Server) handleAdminRevoked(w http.ResponseWriter, r *http.Request) {
	if !s.adminAuthorized(r) {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	s.mu.RLock()
	revoked := s.net.Revoked
	s.mu.RUnlock()
	if revoked == nil {
		revoked = []string{}
	}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(revoked)
}

func (s *Server) handleAdminRevoke(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if !s.adminAuthorized(r) {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}

	var req struct {
		PublicKey string `json:"public_key"`
		Reason   string `json:"reason"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.PublicKey == "" {
		http.Error(w, "bad request: public_key required", http.StatusBadRequest)
		return
	}

	s.Revoke(req.PublicKey)
	w.WriteHeader(http.StatusOK)
}

type topologyNode struct {
	Name   string   `json:"name"`
	MeshIP string   `json:"mesh_ip"`
	Roles  []string `json:"roles"`
}

type topologyTunnel struct {
	From          string `json:"from"`
	To            string `json:"to"`
	Bidirectional bool   `json:"bidirectional"`
}

type topologyReach struct {
	From string `json:"from"`
	To   string `json:"to"`
}

type topologyResponse struct {
	Nodes   []topologyNode   `json:"nodes"`
	Tunnels []topologyTunnel `json:"tunnels"`
	Reach   []topologyReach  `json:"reach"`
}

func (s *Server) handleAdminTopology(w http.ResponseWriter, r *http.Request) {
	if !s.adminAuthorized(r) {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}

	s.mu.RLock()
	net := s.net
	s.mu.RUnlock()

	var active []Device
	for _, d := range net.Devices {
		if !net.IsRevoked(d.PublicKey) {
			active = append(active, d)
		}
	}

	resp := topologyResponse{
		Nodes:   make([]topologyNode, len(active)),
		Tunnels: []topologyTunnel{},
		Reach:   []topologyReach{},
	}

	for i, d := range active {
		resp.Nodes[i] = topologyNode{Name: d.Name, MeshIP: d.MeshIP, Roles: d.Roles}
	}

	seen := make(map[string]bool)
	for _, a := range active {
		for _, b := range active {
			if a.Name >= b.Name {
				continue
			}
			key := a.Name + "|" + b.Name
			if seen[key] {
				continue
			}
			seen[key] = true

			aReachB := net.Policy.Resolve(a.Roles).CanReachDevice(b.Roles)
			bReachA := net.Policy.Resolve(b.Roles).CanReachDevice(a.Roles)

			if aReachB || bReachA {
				resp.Tunnels = append(resp.Tunnels, topologyTunnel{
					From:          a.Name,
					To:            b.Name,
					Bidirectional: aReachB && bReachA,
				})
			}
			if aReachB {
				resp.Reach = append(resp.Reach, topologyReach{From: a.Name, To: b.Name})
			}
			if bReachA {
				resp.Reach = append(resp.Reach, topologyReach{From: b.Name, To: a.Name})
			}
		}
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(resp)
}

func (s *Server) handleAdminStateSave(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if !s.adminAuthorized(r) {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	if s.statePath == "" {
		http.Error(w, "no state file configured", http.StatusInternalServerError)
		return
	}

	s.mu.RLock()
	data, err := json.MarshalIndent(s.net, "", "  ")
	s.mu.RUnlock()
	if err != nil {
		http.Error(w, "marshal failed", http.StatusInternalServerError)
		return
	}

	tmp := s.statePath + ".tmp"
	if err := os.WriteFile(tmp, data, 0o644); err != nil {
		http.Error(w, "write failed", http.StatusInternalServerError)
		return
	}
	if err := os.Rename(tmp, s.statePath); err != nil {
		os.Remove(tmp)
		http.Error(w, "rename failed", http.StatusInternalServerError)
		return
	}

	// Ensure parent dir sync for durability on crash.
	if dir, err := os.Open(filepath.Dir(s.statePath)); err == nil {
		dir.Sync()
		dir.Close()
	}

	w.WriteHeader(http.StatusOK)
}
