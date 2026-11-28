package coord

import (
	"encoding/json"
	"io"
	"net/http"
	"net/netip"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/I232826/ratlines/pkg/cert"
)

// Pairing (certificates only, SHARING.md 8a): a new device joins through
// the owner's main device, by QR code, with the coordinator only as a
// meeting point. The QR code carries a one-time secret; the coordinator
// sees only its hash (the slot ID), never the secret, and every message
// between the two devices is authenticated with it (HMAC). Keys never
// travel: the new device sends its public keys, the main device's owner
// key signs its certificate, and the coordinator registers it after
// checking the chain.
//
//	POST /v1/pair                 main device (signed): open a slot {"id"}
//	POST /v1/pair/{id}/join       new device: {name, wireguard_key, signing_key, roles, mac}
//	GET  /v1/pair/{id}            main device (signed): the join request, if any
//	POST /v1/pair/{id}/approve    main device (signed): {cert, mac}
//	GET  /v1/pair/{id}/result     new device: {cert, mesh_ip, mac}
//
// An invite (a friend's first device, with an identity of their own) uses
// the same slots, open for days: the friend's device sends its own new
// owner key too, and the inviter's device answers with an owner
// certificate for it (cert.InviteOwnerCert) instead of a device
// certificate. The friend's device signs its own and registers
// (POST /v1/register).

// PairJoin is what a new device asks for.
type PairJoin struct {
	Name         string   `json:"name"`
	WireGuardKey string   `json:"wireguard_key"`
	SigningKey   string   `json:"signing_key"`
	Roles        []string `json:"roles,omitempty"`
	// SealKey is the device's key for receiving its owner's identity
	// (pkg/vault), so it carries it too.
	SealKey string `json:"seal_key,omitempty"`
	// OwnerKey: an invited friend's own new owner key (public).
	OwnerKey string `json:"owner_key,omitempty"`
	// Mobile: the device is a phone or tablet (its certificate says so).
	Mobile bool   `json:"mobile,omitempty"`
	MAC    string `json:"mac"` // HMAC with the QR secret (pkg/pair)
}

// PairResult is what the new device gets back.
type PairResult struct {
	Cert   cert.Certificate `json:"cert"`
	MeshIP string           `json:"mesh_ip"`
	// Identity is the owner's identity sealed to the new device: only it
	// can open it, the coordinator just passes it on.
	Identity []byte `json:"identity,omitempty"`
	// OwnerCert answers an invite: the friend's owner key, certified by
	// the inviter's.
	OwnerCert *cert.OwnerCert `json:"owner_cert,omitempty"`
	MAC       string          `json:"mac"` // HMAC with the QR secret, by the main device
}

type pairSlot struct {
	owner   string // the opener's owner ID
	opener  string // the opener's device name
	meshIP  string // the opener's mesh address (new devices get one nearby)
	created time.Time
	ttl     time.Duration // pairTTL, or an invite's days
	join    *PairJoin
	result  *PairResult
}

type pairSlots struct {
	mu sync.Mutex
	m  map[string]*pairSlot
}

const pairTTL = 10 * time.Minute

var pairIDRE = regexp.MustCompile(`^[0-9a-f]{64}$`)

func (ps *pairSlots) get(id string) *pairSlot {
	ps.mu.Lock()
	defer ps.mu.Unlock()
	for k, s := range ps.m {
		if time.Since(s.created) > max(s.ttl, pairTTL) {
			delete(ps.m, k)
		}
	}
	return ps.m[id]
}

func (s *Server) handlePair(w http.ResponseWriter, r *http.Request) {
	rest := strings.TrimPrefix(r.URL.Path, "/v1/pair")
	rest = strings.TrimPrefix(rest, "/")
	id, action, _ := strings.Cut(rest, "/")
	if rest == "" && r.Method == http.MethodPost {
		s.pairOpen(w, r)
		return
	}
	if !pairIDRE.MatchString(id) {
		http.Error(w, "no such pairing", http.StatusNotFound)
		return
	}
	slot := s.pairs.get(id)
	if slot == nil {
		http.Error(w, "no such pairing (expired?)", http.StatusNotFound)
		return
	}
	switch {
	case action == "join" && r.Method == http.MethodPost:
		var j PairJoin
		if json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&j) != nil || j.Name == "" || j.MAC == "" {
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		s.pairs.mu.Lock()
		taken := slot.join != nil
		if !taken {
			slot.join = &j
		}
		s.pairs.mu.Unlock()
		if taken {
			http.Error(w, "someone already joined with this code", http.StatusConflict)
			return
		}
		w.WriteHeader(http.StatusAccepted)
	case action == "result" && r.Method == http.MethodGet:
		s.pairs.mu.Lock()
		res := slot.result
		if res != nil {
			delete(s.pairs.m, id) // handed over once
		}
		s.pairs.mu.Unlock()
		if res == nil {
			w.WriteHeader(http.StatusAccepted)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(res)
	case action == "" && r.Method == http.MethodGet:
		if !s.pairOpener(w, r, slot) {
			return
		}
		s.pairs.mu.Lock()
		j := slot.join
		s.pairs.mu.Unlock()
		if j == nil {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(j)
	case action == "approve" && r.Method == http.MethodPost:
		if !s.pairOpener(w, r, slot) {
			return
		}
		s.pairApprove(w, r, id, slot)
	default:
		http.Error(w, "not found", http.StatusNotFound)
	}
}

// pairOpener checks the request comes from the device that opened slot.
func (s *Server) pairOpener(w http.ResponseWriter, r *http.Request, slot *pairSlot) bool {
	p, err := s.principal(r)
	if err == nil && p.device == slot.opener {
		return true
	}
	// An invite is the owner's: any of their devices may answer it.
	if err == nil && slot.ttl > 0 {
		s.mu.RLock()
		d, ok := s.net.Device(p.device)
		s.mu.RUnlock()
		if ok && d.Owner == slot.owner {
			return true
		}
	}
	http.Error(w, "only the device that showed the code may do that", http.StatusForbidden)
	return false
}

func (s *Server) pairOpen(w http.ResponseWriter, r *http.Request) {
	p, err := s.principal(r)
	if err != nil || p.device == "" {
		http.Error(w, "unauthorized: pairing is opened by a device", http.StatusUnauthorized)
		return
	}
	var req struct {
		ID   string `json:"id"`
		Days int    `json:"days"` // an invite: open this long (at most 7)
	}
	if json.NewDecoder(io.LimitReader(r.Body, 1024)).Decode(&req) != nil || !pairIDRE.MatchString(req.ID) || req.Days < 0 || req.Days > 7 {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	s.mu.RLock()
	d, ok := s.net.Device(p.device)
	s.mu.RUnlock()
	if !ok || d.Owner == "" {
		http.Error(w, "only an owner's device can add devices", http.StatusForbidden)
		return
	}
	s.pairs.mu.Lock()
	if s.pairs.m == nil {
		s.pairs.m = map[string]*pairSlot{}
	}
	if len(s.pairs.m) > 100 {
		s.pairs.mu.Unlock()
		http.Error(w, "too many pairings in progress", http.StatusServiceUnavailable)
		return
	}
	if old, ok := s.pairs.m[req.ID]; ok && old.owner != d.Owner {
		s.pairs.mu.Unlock()
		http.Error(w, "taken", http.StatusConflict)
		return
	} else if ok {
		s.pairs.mu.Unlock() // the same owner opening it again: keep it
		w.WriteHeader(http.StatusCreated)
		return
	}
	s.pairs.m[req.ID] = &pairSlot{owner: d.Owner, opener: d.Name, meshIP: d.MeshIP, created: time.Now(), ttl: time.Duration(req.Days) * 24 * time.Hour}
	s.pairs.mu.Unlock()
	w.WriteHeader(http.StatusCreated)
}

func (s *Server) pairApprove(w http.ResponseWriter, r *http.Request, id string, slot *pairSlot) {
	var req struct {
		Cert      cert.Certificate `json:"cert"`
		Identity  []byte           `json:"identity"`
		OwnerCert *cert.OwnerCert  `json:"owner_cert"`
		MAC       string           `json:"mac"`
	}
	if json.NewDecoder(io.LimitReader(r.Body, 65536)).Decode(&req) != nil || req.MAC == "" || len(req.Identity) > 8192 {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	if req.OwnerCert != nil {
		s.inviteApprove(w, id, slot, *req.OwnerCert, req.MAC)
		return
	}
	s.pairs.mu.Lock()
	j := slot.join
	s.pairs.mu.Unlock()
	if j == nil {
		http.Error(w, "nobody has joined yet", http.StatusConflict)
		return
	}
	c := req.Cert
	if s.anchors == nil {
		http.Error(w, "this coordinator checks no certificates", http.StatusNotImplemented)
		return
	}
	if err := c.Verify(*s.anchors); err != nil {
		http.Error(w, "certificate: "+err.Error(), http.StatusForbidden)
		return
	}
	if c.Owner != slot.owner || c.Delegation == nil {
		http.Error(w, "the certificate must come from the same owner's key", http.StatusForbidden)
		return
	}
	if c.PublicKey != j.WireGuardKey || c.SigningKey != j.SigningKey || c.Name != j.Name {
		http.Error(w, "the certificate isn't for the device that joined", http.StatusForbidden)
		return
	}
	prefix := "10.44.0.0/24"
	if a, err := netip.ParseAddr(slot.meshIP); err == nil {
		if p, err := a.Prefix(24); err == nil {
			prefix = p.String()
		}
	}
	ip, err := s.Register(c.Name, c.PublicKey, c.Roles, "owner:"+c.Owner, prefix)
	if err != nil {
		http.Error(w, err.Error(), http.StatusConflict)
		return
	}
	s.pairs.mu.Lock()
	slot.result = &PairResult{Cert: c, MeshIP: ip, Identity: req.Identity, MAC: req.MAC}
	s.pairs.mu.Unlock()
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]string{"mesh_ip": ip, "id": id})
}

// inviteApprove hands a friend their owner certificate: checked here
// against the network's anchors, signed by the owner who opened the
// invite, for the key the friend's device sent.
func (s *Server) inviteApprove(w http.ResponseWriter, id string, slot *pairSlot, oc cert.OwnerCert, mac string) {
	s.pairs.mu.Lock()
	j := slot.join
	s.pairs.mu.Unlock()
	if j == nil || j.OwnerKey == "" {
		http.Error(w, "nobody has taken the invite yet", http.StatusConflict)
		return
	}
	if s.anchors == nil {
		http.Error(w, "this coordinator checks no certificates", http.StatusNotImplemented)
		return
	}
	if err := oc.Verify(*s.anchors); err != nil {
		http.Error(w, "owner certificate: "+err.Error(), http.StatusForbidden)
		return
	}
	if oc.Via == nil || oc.Via.Owner != slot.owner || oc.Key != j.OwnerKey {
		http.Error(w, "the certificate must be the inviter's, for the friend's key", http.StatusForbidden)
		return
	}
	s.pairs.mu.Lock()
	if slot.result != nil {
		s.pairs.mu.Unlock()
		http.Error(w, "another of your devices answered already", http.StatusConflict)
		return
	}
	slot.result = &PairResult{OwnerCert: &oc, MAC: mac}
	s.pairs.mu.Unlock()
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]string{"id": id})
}
