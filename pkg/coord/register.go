package coord

import (
	"net/http"
	"net/netip"
)

// handleRegister lets a device certified by its owner's own key join by
// itself: one restored from a backup, which carries the owner's identity
// and so could sign its own certificate. Its name stays its owner's: a
// name another owner uses is refused, and the same owner registering a
// name again replaces that device's key (the old one is revoked).
//
//	POST /v1/register   (signed by the new device) → {"mesh_ip": …}
func (s *Server) handleRegister(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if s.anchors == nil {
		http.Error(w, "this coordinator checks no certificates", http.StatusNotImplemented)
		return
	}
	c, err := VerifySignedRequest(r, *s.anchors, &s.replays)
	if err != nil {
		http.Error(w, "unauthorized: "+err.Error(), http.StatusUnauthorized)
		return
	}
	if c.Delegation == nil || c.Owner == "" {
		http.Error(w, "only a device its owner certified registers itself", http.StatusForbidden)
		return
	}
	prefix := "10.44.0.0/24"
	s.mu.RLock()
	mine, known := 0, false
	for _, d := range s.net.Devices {
		if d.Owner == c.Owner && !s.net.IsRevoked(d.PublicKey) {
			mine++
		}
		if d.Name == c.Name {
			known = true
		}
		if d.Owner == c.Owner {
			if a, err := netip.ParseAddr(d.MeshIP); err == nil {
				if p, err := a.Prefix(24); err == nil {
					prefix = p.String()
				}
			}
		}
	}
	s.mu.RUnlock()
	if mine >= maxDevicesPerOwner && !known {
		http.Error(w, "you have as many devices as one person may register yourself; revoke one first", http.StatusForbidden)
		return
	}
	ip, err := s.Register(c.Name, c.PublicKey, c.Roles, "owner:"+c.Owner, prefix)
	if err != nil {
		http.Error(w, err.Error(), http.StatusConflict)
		return
	}
	writeJSONResp(w, map[string]string{"mesh_ip": ip})
}

// maxDevicesPerOwner caps the devices one owner registers by themselves
// (so nobody uses up the network's addresses).
const maxDevicesPerOwner = 32
