package coord

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/netip"
	"regexp"
	"strings"
	"sync"
	"time"

	"ratlines/pkg/cert"
	"ratlines/pkg/guardian"
)

// Recovery by guardians (certificates only, SHARING.md 8a; pkg/guardian).
// The coordinator is only the meeting point: it relays a recovering
// device's throwaway public key to guardians and their sealed shares back.
//
//	POST /v1/recover                  new device: {key, name} → {id}
//	GET  /v1/recover?code=ABC-DEF     guardian device (signed): the request showing that code
//	POST /v1/recover/{id}/share       guardian device (signed): {sealed}
//	GET  /v1/recover/{id}             new device: the sealed shares so far
//	POST /v1/recover/{id}/register    new device: {cert} signed by the recovered owner key

// RecoverRequest is a recovery in progress, as guardians see it.
type RecoverRequest struct {
	ID      string    `json:"id"`
	Key     []byte    `json:"key"`  // the new device's X25519 key
	Name    string    `json:"name"` // who the person says they are (just a hint)
	Code    string    `json:"code"`
	Created time.Time `json:"created"`
}

// SealedShare is a guardian's share, sealed to the recovery key.
type SealedShare struct {
	From   string `json:"from"`
	Sealed []byte `json:"sealed"`
}

type recoverSlot struct {
	req    RecoverRequest
	shares []SealedShare
}

type recoverSlots struct {
	mu sync.Mutex
	m  map[string]*recoverSlot
}

const recoverTTL = time.Hour

var recoverIDRE = regexp.MustCompile(`^[0-9a-f]{32}$`)

func (rs *recoverSlots) get(id string) *recoverSlot {
	rs.mu.Lock()
	defer rs.mu.Unlock()
	for k, s := range rs.m {
		if time.Since(s.req.Created) > recoverTTL {
			delete(rs.m, k)
		}
	}
	return rs.m[id]
}

func (s *Server) handleRecover(w http.ResponseWriter, r *http.Request) {
	rest := strings.TrimPrefix(strings.TrimPrefix(r.URL.Path, "/v1/recover"), "/")
	id, action, _ := strings.Cut(rest, "/")
	if rest == "" {
		switch r.Method {
		case http.MethodPost:
			s.recoverOpen(w, r)
		case http.MethodGet:
			s.recoverFind(w, r)
		default:
			http.Error(w, "not found", http.StatusNotFound)
		}
		return
	}
	if !recoverIDRE.MatchString(id) {
		http.Error(w, "no such recovery", http.StatusNotFound)
		return
	}
	slot := s.recovers.get(id)
	if slot == nil {
		http.Error(w, "no such recovery (expired?)", http.StatusNotFound)
		return
	}
	switch {
	case action == "" && r.Method == http.MethodGet:
		s.recovers.mu.Lock()
		out := append([]SealedShare{}, slot.shares...)
		s.recovers.mu.Unlock()
		writeJSONResp(w, map[string]any{"shares": out})
	case action == "share" && r.Method == http.MethodPost:
		p, err := s.principal(r)
		if err != nil || p.device == "" {
			http.Error(w, "unauthorized: shares come from guardians' devices", http.StatusUnauthorized)
			return
		}
		var req struct {
			Sealed []byte `json:"sealed"`
		}
		if json.NewDecoder(io.LimitReader(r.Body, 8192)).Decode(&req) != nil || len(req.Sealed) == 0 {
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		s.recovers.mu.Lock()
		dup := false
		for _, sh := range slot.shares {
			dup = dup || sh.From == p.device
		}
		if !dup && len(slot.shares) < 64 {
			slot.shares = append(slot.shares, SealedShare{From: p.device, Sealed: req.Sealed})
		}
		s.recovers.mu.Unlock()
		w.WriteHeader(http.StatusNoContent)
	case action == "register" && r.Method == http.MethodPost:
		s.recoverRegister(w, r)
	default:
		http.Error(w, "not found", http.StatusNotFound)
	}
}

func (s *Server) recoverOpen(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Key  []byte `json:"key"`
		Name string `json:"name"`
	}
	if json.NewDecoder(io.LimitReader(r.Body, 1024)).Decode(&req) != nil || len(req.Key) != 32 || len(req.Name) > 64 {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	b := make([]byte, 16)
	rand.Read(b)
	rr := RecoverRequest{ID: hex.EncodeToString(b), Key: req.Key, Name: req.Name, Code: guardian.Code(req.Key), Created: time.Now().UTC()}
	s.recovers.get("") // expire old ones
	s.recovers.mu.Lock()
	if s.recovers.m == nil {
		s.recovers.m = map[string]*recoverSlot{}
	}
	if len(s.recovers.m) >= 100 {
		s.recovers.mu.Unlock()
		http.Error(w, "too many recoveries in progress", http.StatusServiceUnavailable)
		return
	}
	s.recovers.m[rr.ID] = &recoverSlot{req: rr}
	s.recovers.mu.Unlock()
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusCreated)
	writeJSONResp(w, map[string]string{"id": rr.ID, "code": rr.Code})
}

func (s *Server) recoverFind(w http.ResponseWriter, r *http.Request) {
	p, err := s.principal(r)
	if err != nil || p.device == "" {
		http.Error(w, "unauthorized: guardians look up codes from their devices", http.StatusUnauthorized)
		return
	}
	code := guardian.NormalizeCode(r.URL.Query().Get("code"))
	s.recovers.get("")
	s.recovers.mu.Lock()
	out := []RecoverRequest{}
	for _, sl := range s.recovers.m {
		if sl.req.Code == code {
			out = append(out, sl.req)
		}
	}
	s.recovers.mu.Unlock()
	writeJSONResp(w, out)
}

// recoverRegister adds the recovering device with a certificate signed by
// the owner key it put back together, next to the owner's other devices.
func (s *Server) recoverRegister(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Cert cert.Certificate `json:"cert"`
	}
	if json.NewDecoder(io.LimitReader(r.Body, 16384)).Decode(&req) != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	c := req.Cert
	if s.anchors == nil {
		http.Error(w, "this coordinator checks no certificates", http.StatusNotImplemented)
		return
	}
	if err := c.Verify(*s.anchors); err != nil || c.Delegation == nil {
		http.Error(w, "the certificate must be signed by the owner key", http.StatusForbidden)
		return
	}
	prefix := "10.44.0.0/24"
	s.mu.RLock()
	for _, d := range s.net.Devices {
		if d.Owner == c.Owner {
			if a, err := netip.ParseAddr(d.MeshIP); err == nil {
				if p, err := a.Prefix(24); err == nil {
					prefix = p.String()
					break
				}
			}
		}
	}
	s.mu.RUnlock()
	ip, err := s.Register(c.Name, c.PublicKey, c.Roles, "owner:"+c.Owner, prefix)
	if err != nil {
		http.Error(w, err.Error(), http.StatusConflict)
		return
	}
	writeJSONResp(w, map[string]string{"mesh_ip": ip})
}

func writeJSONResp(w http.ResponseWriter, v any) {
	if w.Header().Get("Content-Type") == "" {
		w.Header().Set("Content-Type", "application/json")
	}
	json.NewEncoder(w).Encode(v)
}
