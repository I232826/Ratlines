package coord

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/I232826/Ratlines/pkg/cert"
	"github.com/I232826/Ratlines/pkg/roles"
)

func (s *Server) adminHandler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/v1/admin/network", s.handleAdminNetwork)
	mux.HandleFunc("/v1/admin/devices", s.handleAdminDevices)
	mux.HandleFunc("/v1/admin/devices/", s.handleAdminDevice)
	mux.HandleFunc("/v1/admin/policy", s.handleAdminPolicy)
	mux.HandleFunc("/v1/admin/profile", s.handleAdminProfile)
	mux.HandleFunc("/v1/admin/verifiers", s.handleAdminVerifiers)
	mux.HandleFunc("/v1/admin/handouts", s.handleAdminHandouts)
	mux.HandleFunc("/v1/admin/upkeep", s.handleAdminUpkeep)
	mux.HandleFunc("/v1/admin/resources", s.handleAdminResources)
	mux.HandleFunc("/v1/admin/handouts/", s.handleAdminHandout)
	mux.HandleFunc("/v1/admin/revoked", s.handleAdminRevoked)
	mux.HandleFunc("/v1/admin/revoke", s.handleAdminRevoke)
	mux.HandleFunc("/v1/admin/quarantine", s.handleAdminQuarantine)
	mux.HandleFunc("/v1/admin/restore", s.handleAdminRestore)
	mux.HandleFunc("/v1/admin/topology", s.handleAdminTopology)
	mux.HandleFunc("/v1/admin/state/save", s.handleAdminStateSave)
	mux.HandleFunc("/v1/admin/events", s.handleAdminEvents)
	return mux
}

// adminAuthorized accepts the admin token (or dev mode), or a signed
// request from a device whose certified roles grant CapAdmin.
func (s *Server) adminAuthorized(r *http.Request) bool {
	p, err := s.principal(r)
	return err == nil && p.admin
}

type adminCertInfo struct {
	Issuer    string `json:"issuer"`
	IssuedAt  int64  `json:"issued_at"`
	ExpiresAt int64  `json:"expires_at"`
	Expired   bool   `json:"expired"`
}

type adminDevice struct {
	Device
	LastSeen *time.Time     `json:"last_seen,omitempty"`
	Status   string         `json:"status"`
	CertInfo *adminCertInfo `json:"cert_info,omitempty"`
	// Revoked/Quarantine: whether the device is cut off, and why.
	Revoked    bool        `json:"revoked,omitempty"`
	Quarantine *Quarantine `json:"quarantine,omitempty"`
	// Switch is the dead-man's switch for this device, if its roles set one.
	Switch *adminSwitch `json:"dead_mans_switch,omitempty"`
	// OwnerDisplay is "username #1234-5678", for showing.
	OwnerDisplay string `json:"owner_display,omitempty"`
}

type adminSwitch struct {
	Grace   string     `json:"grace"`
	Action  string     `json:"action"`
	FiresAt *time.Time `json:"fires_at,omitempty"` // nil until the device first checks in
}

// decorate adds cut-off state and the dead-man's switch. Caller holds
// at least the read lock.
func (s *Server) decorate(a adminDevice) adminDevice {
	a.OwnerDisplay = cert.Owner{ID: a.Owner, Name: a.OwnerName}.String()
	a.Revoked = s.net.IsRevoked(a.PublicKey)
	for _, q := range s.net.Quarantined {
		if q.PublicKey == a.PublicKey {
			q := q
			a.Quarantine = &q
		}
	}
	if grace, action := s.net.Policy.Resolve(a.Roles).DeadMansSwitch(); grace > 0 {
		sw := &adminSwitch{Grace: grace.String(), Action: string(action)}
		if last, ok := s.switchClock(a.Name); ok && !a.Revoked && a.Quarantine == nil {
			t := last.Add(grace)
			sw.FiresAt = &t
		}
		a.Switch = sw
	}
	return a
}

func certInfoFromCert(c *cert.Certificate) *adminCertInfo {
	if c == nil {
		return nil
	}
	info := &adminCertInfo{
		Issuer:    c.Issuer,
		IssuedAt:  c.IssuedAt,
		ExpiresAt: c.ExpiresAt,
	}
	if c.ExpiresAt > 0 {
		info.Expired = time.Now().Unix() > c.ExpiresAt
	}
	return info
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
			devs[i] = s.decorate(adminDevice{Device: d, LastSeen: lastSeen, Status: status, CertInfo: certInfoFromCert(s.certs[d.Name])})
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
		s.broadcast(Event{Type: "device_add", Data: map[string]string{"name": d.Name}})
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
		ci := certInfoFromCert(s.certs[name])
		s.mu.RUnlock()
		w.Header().Set("Content-Type", "application/json")
		s.mu.RLock()
		out := s.decorate(adminDevice{Device: d, LastSeen: lastSeen, Status: status, CertInfo: ci})
		s.mu.RUnlock()
		json.NewEncoder(w).Encode(out)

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
		s.broadcast(Event{Type: "device_remove", Data: map[string]string{"name": name}})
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
	if r.Method == http.MethodPut {
		// Replace the policy (roles, rules, dead-man's switch, autopanic…).
		var np roles.Policy
		if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&np); err != nil {
			http.Error(w, "bad request: "+err.Error(), http.StatusBadRequest)
			return
		}
		if err := np.Validate(); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		s.mu.Lock()
		// Every role a device holds must still exist.
		for _, d := range s.net.Devices {
			for _, rn := range d.Roles {
				if _, ok := np.Lookup(rn); !ok {
					s.mu.Unlock()
					http.Error(w, fmt.Sprintf("device %q has role %q, which this policy drops", d.Name, rn), http.StatusConflict)
					return
				}
			}
		}
		s.net.Policy = np
		s.mu.Unlock()
		if s.statePath != "" {
			if err := s.saveState(); err != nil {
				http.Error(w, "saved in memory, but writing the state file failed", http.StatusInternalServerError)
				return
			}
		}
		s.broadcast(Event{Type: "policy", Data: map[string]int{"roles": len(np.Roles)}})
	} else if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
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
		Reason    string `json:"reason"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.PublicKey == "" {
		http.Error(w, "bad request: public_key required", http.StatusBadRequest)
		return
	}

	s.Revoke(req.PublicKey)
	s.broadcast(Event{Type: "revoke", Data: map[string]string{"public_key": req.PublicKey, "reason": req.Reason}})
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
		if !net.IsCutOff(d.PublicKey) {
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

	if err := s.saveState(); err != nil {
		http.Error(w, "save failed", http.StatusInternalServerError)
		return
	}

	s.saveLastSeen()
	s.saveChat()
	w.WriteHeader(http.StatusOK)
}

func (s *Server) handleAdminEvents(w http.ResponseWriter, r *http.Request) {
	// EventSource can't set headers, so also accept token as query param.
	if tok := r.URL.Query().Get("token"); tok != "" && r.Header.Get("Authorization") == "" {
		r.Header.Set("Authorization", "Bearer "+tok)
	}
	if !s.adminAuthorized(r) {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}

	flusher, ok := w.(http.Flusher)
	if !ok {
		http.Error(w, "streaming unsupported", http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")
	w.WriteHeader(http.StatusOK)
	fmt.Fprintf(w, ": connected\n\n")
	flusher.Flush()

	ch := make(chan Event, 16)
	s.addSSEClient(ch)
	defer s.removeSSEClient(ch)

	ctx := r.Context()
	for {
		select {
		case <-ctx.Done():
			return
		case ev := <-ch:
			data, _ := json.Marshal(ev.Data)
			fmt.Fprintf(w, "event: %s\ndata: %s\n\n", ev.Type, data)
			flusher.Flush()
		}
	}
}

// handleAdminProfile reads or sets the network's profile (roles/profile.go):
// GET {profile, features}; PUT a profile.
func (s *Server) handleAdminProfile(w http.ResponseWriter, r *http.Request) {
	if !s.adminAuthorized(r) {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	switch r.Method {
	case http.MethodGet:
	case http.MethodPut:
		var p roles.Profile
		if err := json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&p); err != nil {
			http.Error(w, "bad request: "+err.Error(), http.StatusBadRequest)
			return
		}
		if err := p.Validate(); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		s.mu.Lock()
		s.net.Policy.Profile = p
		s.mu.Unlock()
		if s.statePath != "" {
			if err := s.saveState(); err != nil {
				http.Error(w, "saved in memory, but writing the state file failed", http.StatusInternalServerError)
				return
			}
		}
		s.broadcast(Event{Type: "policy", Data: map[string]string{"profile": p.Features().Preset}})
	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	s.mu.RLock()
	p := s.net.Policy.Profile
	s.mu.RUnlock()
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]any{"profile": p, "features": p.Features()})
}

// handleAdminVerifiers reads or sets who the network trusts to verify
// people (SHARING.md 9a): GET, or PUT a list of {owner, name}.
func (s *Server) handleAdminVerifiers(w http.ResponseWriter, r *http.Request) {
	if !s.adminAuthorized(r) {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	if r.Method == http.MethodPut {
		var vs []roles.Verifier
		if json.NewDecoder(io.LimitReader(r.Body, 16384)).Decode(&vs) != nil {
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		for _, v := range vs {
			if v.Owner == "" {
				http.Error(w, "a verifier is an owner ID", http.StatusBadRequest)
				return
			}
		}
		s.mu.Lock()
		s.net.Policy.Verifiers = vs
		s.mu.Unlock()
		s.persist()
		s.broadcast(Event{Type: "policy", Data: map[string]int{"verifiers": len(vs)}})
	} else if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	s.mu.RLock()
	out := append([]roles.Verifier{}, s.net.Policy.Verifiers...)
	s.mu.RUnlock()
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(out)
}
