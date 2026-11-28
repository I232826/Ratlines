package coord

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"

	"github.com/I232826/Ratlines/pkg/roles"
)

// Handouts: plain WireGuard configs for devices that don't run Ratlines,
// each reaching exactly one share (roles.Handout).
//
//	POST   /v1/admin/handouts        {"name": "tv", "share": "jellyfin"}
//	         → {"name", "address", "config"}  (the only time the private key exists here)
//	DELETE /v1/admin/handouts/{name} → revoked: the gateway drops the peer
func (s *Server) handleAdminHandouts(w http.ResponseWriter, r *http.Request) {
	if !s.adminAuthorized(r) {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	switch r.Method {
	case http.MethodGet:
		s.mu.RLock()
		hs := s.net.Policy.Handouts
		s.mu.RUnlock()
		if hs == nil {
			hs = []roles.Handout{}
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(hs)
	case http.MethodPost:
		var req struct {
			Name  string `json:"name"`
			Share string `json:"share"`
		}
		if err := json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&req); err != nil || req.Name == "" || req.Share == "" {
			http.Error(w, "bad request: name and share required", http.StatusBadRequest)
			return
		}
		priv, err := wgtypes.GeneratePrivateKey()
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		s.mu.Lock()
		share, ok := s.net.Policy.Share(req.Share)
		if !ok {
			s.mu.Unlock()
			http.Error(w, "no such share", http.StatusNotFound)
			return
		}
		gw, ok := s.net.Device(share.Via)
		if !ok {
			s.mu.Unlock()
			http.Error(w, "the share's gateway isn't a device in this network", http.StatusConflict)
			return
		}
		addr, ok := s.net.Policy.NextHandoutAddress()
		if !ok {
			s.mu.Unlock()
			http.Error(w, "no free handout addresses", http.StatusConflict)
			return
		}
		np := s.net.Policy
		np.Handouts = append(append([]roles.Handout(nil), np.Handouts...), roles.Handout{Name: req.Name, Share: req.Share, PublicKey: priv.PublicKey().String(), Address: addr.String()})
		if err := np.Validate(); err != nil {
			s.mu.Unlock()
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		s.net.Policy = np
		s.mu.Unlock()
		if s.statePath != "" {
			_ = s.saveState()
		}
		s.broadcast(Event{Type: "handout", Data: map[string]string{"name": req.Name, "share": req.Share}})
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]string{
			"name": req.Name, "address": addr.String(),
			"config": HandoutConfig(priv, addr.String(), share, gw),
		})
	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

func (s *Server) handleAdminHandout(w http.ResponseWriter, r *http.Request) {
	if !s.adminAuthorized(r) {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	if r.Method != http.MethodDelete {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	name := strings.TrimPrefix(r.URL.Path, "/v1/admin/handouts/")
	s.mu.Lock()
	np := s.net.Policy
	kept := make([]roles.Handout, 0, len(np.Handouts))
	for _, h := range np.Handouts {
		if h.Name != name {
			kept = append(kept, h)
		}
	}
	found := len(kept) != len(np.Handouts)
	np.Handouts = kept
	s.net.Policy = np
	s.mu.Unlock()
	if !found {
		http.Error(w, "no such handout", http.StatusNotFound)
		return
	}
	if s.statePath != "" {
		_ = s.saveState()
	}
	s.broadcast(Event{Type: "handout-revoked", Data: map[string]string{"name": name}})
	w.WriteHeader(http.StatusOK)
}

// HandoutConfig is a wg-quick config for a handed-out client.
func HandoutConfig(priv wgtypes.Key, addr string, share roles.Netshare, gw Device) string {
	var b strings.Builder
	fmt.Fprintf(&b, "# Ratlines share %q via %s — revocable by the network's admins.\n", share.Name, gw.Name)
	fmt.Fprintf(&b, "[Interface]\nPrivateKey = %s\nAddress = %s/32\n\n", priv.String(), addr)
	fmt.Fprintf(&b, "[Peer]\nPublicKey = %s\n", gw.PublicKey)
	if gw.Endpoint != "" {
		fmt.Fprintf(&b, "Endpoint = %s\n", gw.Endpoint)
	} else {
		b.WriteString("# Endpoint = <the gateway's public address:port> (it has none on record; it needs one reachable from where this is used)\n")
	}
	fmt.Fprintf(&b, "AllowedIPs = %s\nPersistentKeepalive = 25\n", share.Prefix())
	return b.String()
}
