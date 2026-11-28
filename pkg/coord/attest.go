package coord

import (
	"encoding/json"
	"io"
	"net"
	"net/http"
	"sort"
	"time"

	"github.com/I232826/ratlines/pkg/roles"
)

// Address attestation (SHARING.md 8b). Servers (roles with the attest
// capability) of verified owners report the address they see each peer
// talk from. A device's address counts — Device.Attested — once servers
// of three different verified people confirm it within the hour; each
// person counts with at most the profile's attesters_per_person servers.
// With attestation on, only attested relays carry onion circuits.
//
//	POST /v1/attest   an attesting device: {device: ip, ...}

const attestWindow = time.Hour

type attestation struct {
	IP string
	At time.Time
}

func (s *Server) handleAttest(w http.ResponseWriter, r *http.Request) {
	p, err := s.principal(r)
	if err != nil || p.device == "" || r.Method != http.MethodPost {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	if !p.grants.Has(roles.CapAttest) {
		http.Error(w, "only servers with the attest capability confirm addresses", http.StatusForbidden)
		return
	}
	var seen map[string]string
	if json.NewDecoder(io.LimitReader(r.Body, 64<<10)).Decode(&seen) != nil || len(seen) > 1000 {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	s.mu.Lock()
	if s.attests == nil {
		s.attests = map[string]map[string]attestation{}
	}
	now := time.Now()
	for dev, ip := range seen {
		if net.ParseIP(ip) == nil || dev == p.device {
			continue
		}
		if s.attests[dev] == nil {
			s.attests[dev] = map[string]attestation{}
		}
		s.attests[dev][p.device] = attestation{IP: ip, At: now}
	}
	s.recountAttestedLocked()
	s.mu.Unlock()
	w.WriteHeader(http.StatusNoContent)
}

// recountAttestedLocked sets every device's attested address.
func (s *Server) recountAttestedLocked() {
	f := s.net.Policy.Profile.Features()
	perPerson := max(f.AttestersPerPerson, 1)
	verified := map[string]bool{}
	for _, v := range s.net.Verifications {
		if _, ok := s.verified(v.Statement.Subject); ok {
			verified[v.Statement.Subject] = true
		}
	}
	for i, d := range s.net.Devices {
		// ip → owner → attesting devices of that owner
		votes := map[string]map[string][]string{}
		for attester, a := range s.attests[d.Name] {
			if time.Since(a.At) > attestWindow {
				continue
			}
			ad, ok := s.net.Device(attester)
			if !ok || ad.Owner == "" || !verified[ad.Owner] || ad.Owner == d.Owner || s.net.IsCutOff(ad.PublicKey) {
				continue
			}
			if votes[a.IP] == nil {
				votes[a.IP] = map[string][]string{}
			}
			votes[a.IP][ad.Owner] = append(votes[a.IP][ad.Owner], attester)
		}
		best := ""
		for ip, owners := range votes {
			people := 0
			for _, devs := range owners {
				sort.Strings(devs)
				if len(devs) > perPerson {
					devs = devs[:perPerson]
				}
				if len(devs) > 0 {
					people++
				}
			}
			if people >= 3 {
				best = ip
			}
		}
		s.net.Devices[i].Attested = best
	}
}
