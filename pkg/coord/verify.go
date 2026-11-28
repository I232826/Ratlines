package coord

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/I232826/ratlines/pkg/cert"
	"github.com/I232826/ratlines/pkg/roles"
	"github.com/I232826/ratlines/pkg/verify"
)

// Verification and co-ownership (SHARING.md 9a; pkg/verify).
//
//	GET  /v1/owner-certs/{owner}          an owner's certificate (public)
//	GET  /v1/verifications                who verified whom (public)
//	POST /v1/verifications                a verifier's device: {statement, sealed_record, kc_sealed}
//	GET  /v1/verifications/mine           the subject's devices: their entry, with K_c sealed to them
//	GET  /v1/agreements                   the caller's agreements
//	POST /v1/agreements                   {title, hardware, value, members[{owner, share}]}
//	POST /v1/agreements/{id}/sign         {sig, kc{member: sealed}, identity{member: sealed}}
//	POST /v1/agreements/{id}/open         {member, reason, kc_sealed}: ask the member's verifier
//	GET  /v1/openings                     public log; the verifier and requester see more
//	POST /v1/openings/{id}/result         the verifier's device: {sealed}

// Verification is a verifier's statement and the escrowed record.
type Verification struct {
	Statement    verify.Statement `json:"statement"`
	SealedRecord []byte           `json:"sealed_record,omitempty"`
	KCSealed     []byte           `json:"kc_sealed,omitempty"` // K_c, sealed to the subject's owner key
}

// AgreementEntry is an agreement and its signatures.
type AgreementEntry struct {
	verify.Agreement
	Sigs map[string]string `json:"sigs"` // member owner → signature
	// From each member, to each other member: their K_c and their stated
	// identity, sealed to the recipient's owner key.
	KC       map[string]map[string][]byte `json:"kc,omitempty"`
	Identity map[string]map[string][]byte `json:"identity,omitempty"`
	Active   bool                         `json:"active"`
}

// Opening is a request to open a member's verified identity.
type Opening struct {
	ID         string    `json:"id"`
	Agreement  string    `json:"agreement"`
	Member     string    `json:"member"`
	Requester  string    `json:"requester"`
	Verifier   string    `json:"verifier"`
	Reason     string    `json:"reason"`
	At         time.Time `json:"at"`
	Done       bool      `json:"done"`
	KCSealed   []byte    `json:"kc_sealed,omitempty"`     // the member's K_c, sealed to the verifier
	Result     []byte    `json:"result,omitempty"`        // the record, sealed to the requester
	SealedRecd []byte    `json:"sealed_record,omitempty"` // shown to the verifier
}

func (s *Server) ownerCert(owner string) (cert.OwnerCert, bool) {
	for _, oc := range s.net.OwnerCerts {
		if oc.Owner == owner {
			return oc, true
		}
	}
	return cert.OwnerCert{}, false
}

func (s *Server) verified(owner string) (Verification, bool) {
	for _, v := range s.net.Verifications {
		if v.Statement.Subject == owner && slices.ContainsFunc(s.net.Policy.Verifiers, func(x roles.Verifier) bool { return x.Owner == v.Statement.Verifier }) {
			return v, true
		}
	}
	return Verification{}, false
}

func (s *Server) handleVerify(w http.ResponseWriter, r *http.Request) {
	path := r.URL.Path
	if strings.HasPrefix(path, "/v1/owner-certs/") && r.Method == http.MethodGet {
		s.mu.RLock()
		oc, ok := s.ownerCert(strings.TrimPrefix(path, "/v1/owner-certs/"))
		s.mu.RUnlock()
		if !ok {
			http.Error(w, "no certificate published for that owner", http.StatusNotFound)
			return
		}
		writeJSONResp(w, oc)
		return
	}
	p, err := s.principal(r)
	if err != nil || (p.device == "" && !p.admin) {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	s.mu.RLock()
	me, _ := s.net.Device(p.device)
	s.mu.RUnlock()
	switch {
	case path == "/v1/verifications" && r.Method == http.MethodGet:
		s.mu.RLock()
		out := []verify.Statement{}
		for _, v := range s.net.Verifications {
			out = append(out, v.Statement)
		}
		s.mu.RUnlock()
		writeJSONResp(w, out)
	case path == "/v1/verifications" && r.Method == http.MethodPost:
		s.verificationAdd(w, r, me)
	case path == "/v1/verifications/mine" && r.Method == http.MethodGet:
		s.mu.RLock()
		v, ok := s.verified(me.Owner)
		s.mu.RUnlock()
		if !ok || me.Owner == "" {
			http.Error(w, "not verified", http.StatusNotFound)
			return
		}
		v.SealedRecord = nil
		writeJSONResp(w, v)
	case path == "/v1/agreements" && r.Method == http.MethodGet:
		s.mu.RLock()
		out := []AgreementEntry{}
		for _, a := range s.net.Agreements {
			if slices.ContainsFunc(a.Members, func(m verify.Member) bool { return m.Owner == me.Owner }) || p.admin {
				out = append(out, a)
			}
		}
		s.mu.RUnlock()
		writeJSONResp(w, out)
	case path == "/v1/agreements" && r.Method == http.MethodPost:
		s.agreementPropose(w, r, me)
	case strings.HasPrefix(path, "/v1/agreements/") && strings.HasSuffix(path, "/sign") && r.Method == http.MethodPost:
		s.agreementSign(w, r, me, strings.TrimSuffix(strings.TrimPrefix(path, "/v1/agreements/"), "/sign"))
	case strings.HasPrefix(path, "/v1/agreements/") && strings.HasSuffix(path, "/open") && r.Method == http.MethodPost:
		s.openingRequest(w, r, me, strings.TrimSuffix(strings.TrimPrefix(path, "/v1/agreements/"), "/open"))
	case path == "/v1/openings" && r.Method == http.MethodGet:
		s.mu.RLock()
		out := []Opening{}
		for _, o := range s.net.Openings {
			switch me.Owner {
			case o.Verifier:
				if !o.Done {
					if v, ok := s.verified(o.Member); ok {
						o.SealedRecd = v.SealedRecord
					}
				}
			case o.Requester:
				o.KCSealed = nil
			default:
				o.KCSealed, o.Result = nil, nil // the public log
			}
			out = append(out, o)
		}
		s.mu.RUnlock()
		writeJSONResp(w, out)
	case strings.HasPrefix(path, "/v1/openings/") && strings.HasSuffix(path, "/result") && r.Method == http.MethodPost:
		id := strings.TrimSuffix(strings.TrimPrefix(path, "/v1/openings/"), "/result")
		var req struct {
			Sealed []byte `json:"sealed"`
		}
		if json.NewDecoder(io.LimitReader(r.Body, 16384)).Decode(&req) != nil || len(req.Sealed) == 0 {
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		s.mu.Lock()
		i := slices.IndexFunc(s.net.Openings, func(o Opening) bool { return o.ID == id })
		if i < 0 || me.Owner == "" || s.net.Openings[i].Verifier != me.Owner || s.net.Openings[i].Done {
			s.mu.Unlock()
			http.Error(w, "no such opening for you", http.StatusNotFound)
			return
		}
		s.net.Openings[i].Result, s.net.Openings[i].Done, s.net.Openings[i].KCSealed = req.Sealed, true, nil
		s.mu.Unlock()
		s.persist()
		s.broadcast(Event{Type: "opening", Data: map[string]string{"id": id}})
		w.WriteHeader(http.StatusNoContent)
	default:
		http.Error(w, "not found", http.StatusNotFound)
	}
}

func (s *Server) verificationAdd(w http.ResponseWriter, r *http.Request, me Device) {
	var req Verification
	if json.NewDecoder(io.LimitReader(r.Body, 32768)).Decode(&req) != nil || len(req.SealedRecord) == 0 || len(req.KCSealed) == 0 {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	st := req.Statement
	s.mu.Lock()
	defer s.mu.Unlock()
	vc, vok := s.ownerCert(st.Verifier)
	sc, sok := s.ownerCert(st.Subject)
	switch {
	case me.Owner == "" || me.Owner != st.Verifier:
		http.Error(w, "a verification comes from the verifier's own device", http.StatusForbidden)
	case !slices.ContainsFunc(s.net.Policy.Verifiers, func(x roles.Verifier) bool { return x.Owner == st.Verifier }):
		http.Error(w, "this network doesn't name you as a verifier", http.StatusForbidden)
	case !vok || vc.Key != st.VerifierKey || st.Check() != nil:
		http.Error(w, "the statement isn't signed with your owner key", http.StatusForbidden)
	case !sok || sc.Key != st.SubjectKey:
		http.Error(w, "that person's owner key isn't the one published", http.StatusConflict)
	case st.Subject == st.Verifier:
		http.Error(w, "a verifier can't verify themselves", http.StatusBadRequest)
	default:
		s.net.Verifications = slices.DeleteFunc(s.net.Verifications, func(v Verification) bool {
			return v.Statement.Subject == st.Subject && v.Statement.Verifier == st.Verifier
		})
		s.net.Verifications = append(s.net.Verifications, req)
		go s.persist()
		w.WriteHeader(http.StatusNoContent)
	}
}

func (s *Server) agreementPropose(w http.ResponseWriter, r *http.Request, me Device) {
	var req struct {
		Title    string          `json:"title"`
		Hardware string          `json:"hardware"`
		Value    string          `json:"value"`
		Members  []verify.Member `json:"members"`
	}
	if json.NewDecoder(io.LimitReader(r.Body, 16384)).Decode(&req) != nil || req.Title == "" || req.Hardware == "" || len(req.Members) < 2 || len(req.Members) > 50 {
		http.Error(w, "an agreement needs a title, the hardware and at least two members", http.StatusBadRequest)
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	needVerified := s.net.Policy.Profile.Features().Verification
	seen := map[string]bool{}
	for i, m := range req.Members {
		oc, ok := s.ownerCert(m.Owner)
		if !ok || seen[m.Owner] {
			http.Error(w, "every member needs a published owner certificate, once: "+m.Owner, http.StatusConflict)
			return
		}
		seen[m.Owner] = true
		req.Members[i].Name = cert.Owner{ID: oc.Owner, Name: oc.OwnerName}.String()
		if _, ok := s.verified(m.Owner); needVerified && !ok {
			http.Error(w, req.Members[i].Name+" isn't verified yet (this network requires it for shared hardware)", http.StatusConflict)
			return
		}
	}
	if !seen[me.Owner] {
		http.Error(w, "you'd be a member of what you propose", http.StatusForbidden)
		return
	}
	b := make([]byte, 8)
	rand.Read(b)
	a := verify.Agreement{ID: hex.EncodeToString(b), Title: req.Title, Hardware: req.Hardware, Value: req.Value, Members: req.Members, Created: time.Now().UTC().Truncate(time.Second)}
	a.Terms = verify.Terms(a.Title, a.Hardware, a.Value, a.Members)
	s.net.Agreements = append(s.net.Agreements, AgreementEntry{Agreement: a, Sigs: map[string]string{}})
	go s.persist()
	writeJSONResp(w, a)
}

func (s *Server) agreementSign(w http.ResponseWriter, r *http.Request, me Device, id string) {
	var req struct {
		Sig      string            `json:"sig"`
		KC       map[string][]byte `json:"kc"`
		Identity map[string][]byte `json:"identity"`
	}
	if json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&req) != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	i := slices.IndexFunc(s.net.Agreements, func(a AgreementEntry) bool { return a.ID == id })
	if i < 0 || !slices.ContainsFunc(s.net.Agreements[i].Members, func(m verify.Member) bool { return m.Owner == me.Owner }) {
		http.Error(w, "no such agreement of yours", http.StatusNotFound)
		return
	}
	a := &s.net.Agreements[i]
	oc, _ := s.ownerCert(me.Owner)
	key, err := cert.ParsePublicKey(oc.Key)
	sig, _ := hex.DecodeString(req.Sig)
	if err != nil || !ed25519.Verify(key, a.Message(), sig) {
		http.Error(w, "the signature isn't your owner key's", http.StatusForbidden)
		return
	}
	for _, m := range a.Members {
		if m.Owner != me.Owner && (len(req.KC[m.Owner]) == 0 || len(req.Identity[m.Owner]) == 0) {
			http.Error(w, "your key half and identity go to every other member", http.StatusBadRequest)
			return
		}
	}
	if a.KC == nil {
		a.KC, a.Identity = map[string]map[string][]byte{}, map[string]map[string][]byte{}
	}
	a.Sigs[me.Owner], a.KC[me.Owner], a.Identity[me.Owner] = req.Sig, req.KC, req.Identity
	a.Active = len(a.Sigs) == len(a.Members)
	go s.persist()
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) openingRequest(w http.ResponseWriter, r *http.Request, me Device, id string) {
	var req struct {
		Member   string `json:"member"`
		Reason   string `json:"reason"`
		KCSealed []byte `json:"kc_sealed"`
	}
	if json.NewDecoder(io.LimitReader(r.Body, 16384)).Decode(&req) != nil || req.Reason == "" || len(req.KCSealed) == 0 {
		http.Error(w, "bad request: say why", http.StatusBadRequest)
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	i := slices.IndexFunc(s.net.Agreements, func(a AgreementEntry) bool { return a.ID == id })
	isMember := func(o string) bool {
		return i >= 0 && slices.ContainsFunc(s.net.Agreements[i].Members, func(m verify.Member) bool { return m.Owner == o })
	}
	if i < 0 || !s.net.Agreements[i].Active || !isMember(me.Owner) || !isMember(req.Member) || req.Member == me.Owner {
		http.Error(w, "only a fellow member of an agreement everyone signed can ask", http.StatusForbidden)
		return
	}
	v, ok := s.verified(req.Member)
	if !ok {
		http.Error(w, "that member isn't verified", http.StatusConflict)
		return
	}
	b := make([]byte, 8)
	rand.Read(b)
	o := Opening{ID: hex.EncodeToString(b), Agreement: id, Member: req.Member, Requester: me.Owner, Verifier: v.Statement.Verifier,
		Reason: req.Reason, At: time.Now().UTC(), KCSealed: req.KCSealed}
	s.net.Openings = append(s.net.Openings, o)
	go s.persist()
	s.broadcast(Event{Type: "opening", Data: map[string]string{"id": o.ID}})
	o.KCSealed = nil
	writeJSONResp(w, o)
}
