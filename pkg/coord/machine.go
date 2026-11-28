package coord

import (
	"net/http"
	"slices"
	"time"

	"github.com/I232826/Ratlines/pkg/roles"
)

// A machine's own calendar (decentralized mode): a gaming PC runs this
// server for itself alone. It knows the network from the machine's own
// view, books only the machine's own resources, and keeps the bookings,
// the line and the credit with the machine on the machine. Nobody else
// keeps a copy that counts.

// SyncView takes the network as the machine sees it (devices, who is cut
// off, roles) and the machine's own resources, keeping the calendar.
func (s *Server) SyncView(n Network, own []roles.Resource) {
	s.mu.Lock()
	s.net.Devices = n.Devices
	s.net.Revoked = n.Revoked
	s.net.Quarantined = n.Quarantined
	s.net.Policy.Roles = n.Policy.Roles
	s.net.Policy.Profile = n.Policy.Profile
	s.net.Policy.Resources = own
	// Bookings of resources the machine no longer shares go; their
	// history stays for charges until it ages out.
	s.net.Line = slices.DeleteFunc(s.net.Line, func(e LineEntry) bool {
		return !slices.ContainsFunc(own, func(r roles.Resource) bool { return r.Name == e.Resource })
	})
	s.mu.Unlock()
}

// SetPresence is what the machine reports about itself: when someone last
// used its keyboard and mouse, and whether its owner offers it.
func (s *Server) SetPresence(device string, p Presence) {
	s.mu.Lock()
	s.presence[device] = p
	s.mu.Unlock()
}

// SetActivity notes traffic from a mesh address (sessions with none for
// a while are released).
func (s *Server) SetActivity(meshIP string, t time.Time) {
	s.mu.Lock()
	if t.After(s.activity[meshIP]) {
		s.activity[meshIP] = t
	}
	s.mu.Unlock()
}

// Holds is who has which resource now.
func (s *Server) Holds() []roles.Hold {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return slices.Clone(s.net.Policy.Holds)
}

// MachineHandler serves only the calendar and the credit: what other
// devices ask a machine about itself.
func (s *Server) MachineHandler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/v1/resources", s.handleResources)
	mux.HandleFunc("/v1/bookings", s.handleBookings)
	mux.HandleFunc("/v1/bookings/", s.handleBookings)
	mux.HandleFunc("/v1/credits", s.handleCredits)
	mux.HandleFunc("/v1/credits/", s.handleCredits)
	return mux
}

// ChargeNow is the machine charging its guests for their time.
func (s *Server) ChargeNow(device, owner string, now time.Time) []Credit {
	s.mu.Lock()
	made := s.chargePlay(device, owner, now)
	s.mu.Unlock()
	if len(made) > 0 {
		s.persist()
	}
	return made
}
