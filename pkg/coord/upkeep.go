package coord

import (
	"encoding/json"
	"net/http"
	"sort"

	"github.com/I232826/Ratlines/pkg/cert"
	"github.com/I232826/Ratlines/pkg/energy"
)

// Upkeep statements, as hosts report them (Announcement.Upkeep).
//
//	GET /v1/admin/upkeep  every host's statement (admins)
//	GET /v1/upkeep        a device's owner's view: what they owe each host,
//	                      and the statements of hosts they own

// HostUpkeep is one host's statement, with owners as people see them.
type HostUpkeep struct {
	Host      string            `json:"host"`
	HostOwner string            `json:"host_owner,omitempty"`
	Statement energy.Statement  `json:"statement"`
	Names     map[string]string `json:"names"`
}

func (s *Server) upkeepNames() map[string]string {
	names := map[string]string{}
	for _, d := range s.net.Devices {
		if d.Owner != "" {
			names[d.Owner] = cert.Owner{ID: d.Owner, Name: d.OwnerName}.String()
		}
		names["device:"+d.Name] = d.Name + " (no owner set)"
	}
	for _, h := range s.net.Policy.Handouts {
		names["handout:"+h.Name] = h.Name + " (handed-out config)"
	}
	return names
}

func (s *Server) allUpkeep() []HostUpkeep {
	names := s.upkeepNames()
	var out []HostUpkeep
	for host, st := range s.upkeep {
		hu := HostUpkeep{Host: host, Statement: st, Names: names}
		if d, ok := s.net.Device(host); ok {
			hu.HostOwner = d.Owner
		}
		out = append(out, hu)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Host < out[j].Host })
	return out
}

func (s *Server) handleAdminUpkeep(w http.ResponseWriter, r *http.Request) {
	if !s.adminAuthorized(r) {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	s.mu.RLock()
	out := s.allUpkeep()
	s.mu.RUnlock()
	if out == nil {
		out = []HostUpkeep{}
	}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(out)
}

// MyUpkeep is a device owner's view.
type MyUpkeep struct {
	Owner string       `json:"owner"`
	Owes  []OwedPart   `json:"owes"`
	Hosts []HostUpkeep `json:"hosts"` // statements of hosts this owner runs
}

// OwedPart is what the owner owes one host this month.
type OwedPart struct {
	Host      string  `json:"host"`
	HostOwner string  `json:"host_owner"`
	Amount    float64 `json:"amount"`
	Currency  string  `json:"currency"`
	Month     string  `json:"month"`
}

func (s *Server) handleUpkeep(w http.ResponseWriter, r *http.Request) {
	p, err := s.principal(r)
	if err != nil || p.device == "" {
		http.Error(w, "unauthorized: needs a request signed by a device", http.StatusUnauthorized)
		return
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	d, ok := s.net.Device(p.device)
	if !ok {
		http.Error(w, "unknown device", http.StatusNotFound)
		return
	}
	owner := d.Owner
	if owner == "" {
		owner = "device:" + d.Name
	}
	names := s.upkeepNames()
	out := MyUpkeep{Owner: names[owner], Owes: []OwedPart{}, Hosts: []HostUpkeep{}}
	for _, hu := range s.allUpkeep() {
		if hu.HostOwner == owner || hu.Host == d.Name {
			out.Hosts = append(out.Hosts, hu)
			continue
		}
		for _, part := range hu.Statement.Parts {
			// Every use is listed, even what rounds to 0.00 so far.
			if part.Owner == owner && !part.Host {
				out.Owes = append(out.Owes, OwedPart{Host: hu.Host, HostOwner: names[hu.HostOwner], Amount: part.Amount, Currency: hu.Statement.Currency, Month: hu.Statement.Month})
			}
		}
	}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(out)
}
