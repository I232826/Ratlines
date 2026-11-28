package coord

import (
	"encoding/json"
	"io"
	"net/http"

	"github.com/I232826/ratlines/pkg/cert"
)

// handleSuccession takes in an owner's new key (cert/succession.go): it
// proves itself, signed by the old key and the new, the new one certified
// by the owner's issuer. The first succession of a key wins.
//
//	POST /v1/succession   (signed by any device of the network)
func (s *Server) handleSuccession(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if s.anchors == nil {
		http.Error(w, "this coordinator checks no certificates", http.StatusNotImplemented)
		return
	}
	if _, err := VerifySignedRequest(r, *s.anchors, &s.replays); err != nil {
		http.Error(w, "unauthorized: "+err.Error(), http.StatusUnauthorized)
		return
	}
	var x cert.Succession
	if json.NewDecoder(io.LimitReader(r.Body, 1<<16)).Decode(&x) != nil {
		http.Error(w, "bad succession", http.StatusBadRequest)
		return
	}
	isNew, err := cert.Accept(x, *s.anchors)
	if err != nil {
		http.Error(w, err.Error(), http.StatusForbidden)
		return
	}
	if !isNew && !succeededAs(x) {
		http.Error(w, "that key was succeeded already", http.StatusConflict)
		return
	}
	s.mu.Lock()
	have := false
	for _, e := range s.net.Successions {
		have = have || e.Old == x.Old
	}
	if !have {
		s.net.Successions = append(s.net.Successions, x)
	}
	s.mu.Unlock()
	if !have {
		s.persist()
	}
	w.WriteHeader(http.StatusNoContent)
}

func succeededAs(x cert.Succession) bool {
	for _, e := range cert.Successions() {
		if e.Old == x.Old {
			return e.NewSig == x.NewSig
		}
	}
	return false
}
