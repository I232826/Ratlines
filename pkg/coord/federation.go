package coord

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/I232826/ratlines/pkg/roles"
)

// Federation between networks (SHARING.md 7). Two coordinators that list
// each other (with a shared token) exchange what they share with each
// other: each exports its devices (keys, mesh addresses, endpoints — no
// roles) and the shares and grants it gives the other network
// ("network:<name>" in a grant's To). The other side imports them under
// "<network>/" names. A device then sees the other network's gateways
// that grant its network something, and those gateways see the other
// network's devices; nothing else crosses. The networks' mesh ranges
// must differ (colliding addresses are dropped).
//
//	GET /v1/federation/export   the peer coordinator (Bearer <shared token>)

// FederationConfig is the coordinator's -federation file.
type FederationConfig struct {
	Name  string    `json:"name"` // this network's name
	Peers []FedPeer `json:"peers"`
}

// FedPeer is another network.
type FedPeer struct {
	Name  string `json:"name"`
	URL   string `json:"url"`
	Token string `json:"token"` // shared by both coordinators
}

// FedExport is what one network shows another.
type FedExport struct {
	Network   string           `json:"network"`
	Devices   []Device         `json:"devices"`
	Netshares []roles.Netshare `json:"netshares"`
	Grants    []roles.Grant    `json:"grants"`
}

// LoadFederation reads a -federation file.
func LoadFederation(path string) (FederationConfig, error) {
	var c FederationConfig
	raw, err := os.ReadFile(path)
	if err != nil {
		return c, err
	}
	if err := json.Unmarshal(raw, &c); err != nil {
		return c, err
	}
	if c.Name == "" || strings.ContainsAny(c.Name, "/:") {
		return c, fmt.Errorf("federation: this network needs a name (no / or :)")
	}
	for _, p := range c.Peers {
		if p.Name == "" || p.URL == "" || len(p.Token) < 16 || strings.ContainsAny(p.Name, "/:") {
			return c, fmt.Errorf("federation: peer %q needs a name, url and a token of 16+ characters", p.Name)
		}
	}
	return c, nil
}

// SetFederation turns federation on.
func (s *Server) SetFederation(c FederationConfig) {
	s.mu.Lock()
	s.fed, s.fedImports = &c, map[string]FedExport{}
	s.mu.Unlock()
}

func (s *Server) handleFederationExport(w http.ResponseWriter, r *http.Request) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.fed == nil {
		http.Error(w, "not federated", http.StatusNotFound)
		return
	}
	peer := ""
	for _, p := range s.fed.Peers {
		if subtle.ConstantTimeCompare([]byte(r.Header.Get("Authorization")), []byte("Bearer "+p.Token)) == 1 {
			peer = p.Name
		}
	}
	if peer == "" {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	out := FedExport{Network: s.fed.Name, Devices: []Device{}, Netshares: []roles.Netshare{}, Grants: []roles.Grant{}}
	shared := map[string]bool{} // gateway/share pairs granted to the peer
	for _, g := range s.net.Policy.Grants {
		if slices.Contains(g.To, "network:"+peer) {
			g.To = []string{"network:" + peer}
			out.Grants = append(out.Grants, g)
			shared[g.IssuedBy+"\x00"+g.Share] = true
		}
	}
	for _, sh := range s.net.Policy.Netshares {
		if shared[sh.Via+"\x00"+sh.Name] {
			out.Netshares = append(out.Netshares, sh)
		}
	}
	for _, d := range s.net.Devices {
		if s.net.IsCutOff(d.PublicKey) || d.PublicKey == "" {
			continue
		}
		out.Devices = append(out.Devices, Device{Name: d.Name, PublicKey: d.PublicKey, MeshIP: d.MeshIP,
			Endpoint: d.Endpoint, LocalEndpoints: d.LocalEndpoints, Owner: d.Owner, OwnerName: d.OwnerName})
	}
	writeJSONResp(w, out)
}

// RunFederation fetches every peer's export until ctx ends.
func (s *Server) RunFederation(ctx context.Context, logger *slog.Logger) {
	client := &http.Client{Timeout: 20 * time.Second}
	for {
		s.mu.RLock()
		cfg := s.fed
		s.mu.RUnlock()
		if cfg == nil {
			return
		}
		for _, p := range cfg.Peers {
			req, _ := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimRight(p.URL, "/")+"/v1/federation/export", nil)
			req.Header.Set("Authorization", "Bearer "+p.Token)
			resp, err := client.Do(req)
			if err != nil {
				logger.Warn("federation: peer unreachable", "peer", p.Name, "err", err)
				continue
			}
			var ex FedExport
			err = json.NewDecoder(io.LimitReader(resp.Body, 8<<20)).Decode(&ex)
			resp.Body.Close()
			if err != nil || resp.StatusCode != http.StatusOK || ex.Network != p.Name {
				logger.Warn("federation: bad export", "peer", p.Name, "status", resp.Status)
				continue
			}
			s.mu.Lock()
			s.fedImports[p.Name] = ex
			s.mu.Unlock()
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(20 * time.Second):
		}
	}
}

// federated is the network with what peers share merged in (callers hold
// s.mu): their devices as "<peer>/<name>" with Network set, their shares
// and grants for this network renamed to match; local devices carry this
// network's name.
func (s *Server) federated() Network {
	if s.fed == nil || len(s.fedImports) == 0 {
		return s.net
	}
	n := s.net
	n.Devices = make([]Device, 0, len(s.net.Devices))
	used := map[string]bool{}
	for _, d := range s.net.Devices {
		d.Network = s.fed.Name
		used[d.MeshIP] = true
		n.Devices = append(n.Devices, d)
	}
	n.Policy.Netshares = slices.Clone(s.net.Policy.Netshares)
	n.Policy.Grants = slices.Clone(s.net.Policy.Grants)
	for peer, ex := range s.fedImports {
		pre := peer + "/"
		for _, d := range ex.Devices {
			if used[d.MeshIP] || d.MeshIP == "" {
				continue // overlapping mesh ranges: not reachable
			}
			d.Name, d.Network, d.Roles = pre+d.Name, peer, nil
			if d.Owner != "" {
				d.Owner = peer + ":" + d.Owner
			}
			n.Devices = append(n.Devices, d)
		}
		for _, sh := range ex.Netshares {
			sh.Via, sh.OfferedBy = pre+sh.Via, pre+sh.OfferedBy
			sh.Name = pre + sh.Name
			n.Policy.Netshares = append(n.Policy.Netshares, sh)
		}
		for _, g := range ex.Grants {
			if !slices.Contains(g.To, "network:"+s.fed.Name) {
				continue
			}
			g.IssuedBy, g.Share, g.ID = pre+g.IssuedBy, pre+g.Share, pre+g.ID
			g.To = []string{"network:" + s.fed.Name}
			n.Policy.Grants = append(n.Policy.Grants, g)
		}
	}
	return n
}
