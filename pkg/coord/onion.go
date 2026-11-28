package coord

import (
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/I232826/ratlines/pkg/onion"
)

// Hidden services' descriptors (pkg/onion): where each waits. Signed by
// the service's key; kept in memory (services republish).
//
//	POST /v1/onion/services          a device: a signed descriptor
//	GET  /v1/onion/services/{key}    a device: the descriptor

type onionDir struct {
	mu sync.Mutex
	m  map[string]onion.Descriptor
}

func (s *Server) handleOnion(w http.ResponseWriter, r *http.Request) {
	p, err := s.principal(r)
	if err != nil || (p.device == "" && !p.admin) {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	s.mu.RLock()
	on := s.net.Policy.Profile.Features().Onion
	s.mu.RUnlock()
	if !on {
		http.Error(w, "onion routing is off in this network's profile", http.StatusNotFound)
		return
	}
	switch {
	case r.URL.Path == "/v1/onion/services" && r.Method == http.MethodPost:
		var d onion.Descriptor
		if json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&d) != nil || d.Check() != nil || time.Since(time.Unix(d.At, 0)).Abs() > 10*time.Minute {
			http.Error(w, "not a fresh, signed descriptor", http.StatusBadRequest)
			return
		}
		s.onion.mu.Lock()
		if s.onion.m == nil {
			s.onion.m = map[string]onion.Descriptor{}
		}
		if old, ok := s.onion.m[d.Service]; !ok || old.At <= d.At {
			s.onion.m[d.Service] = d
		}
		s.onion.mu.Unlock()
		w.WriteHeader(http.StatusNoContent)
	case strings.HasPrefix(r.URL.Path, "/v1/onion/services/") && r.Method == http.MethodGet:
		s.onion.mu.Lock()
		d, ok := s.onion.m[strings.TrimPrefix(r.URL.Path, "/v1/onion/services/")]
		s.onion.mu.Unlock()
		if !ok {
			http.Error(w, "no such service", http.StatusNotFound)
			return
		}
		writeJSONResp(w, d)
	default:
		http.Error(w, "not found", http.StatusNotFound)
	}
}
