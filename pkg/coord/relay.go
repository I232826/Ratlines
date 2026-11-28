package coord

import (
	"net/http"
	"strings"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"

	"github.com/I232826/ratlines/pkg/relay"
)

// handleRelay upgrades an authenticated device's request into its relay
// connection (see pkg/relay). A device may only hold its own connection,
// and the hub only forwards between devices that are enrolled, not cut
// off, and whose roles give them a tunnel — the same rule as peer lists.
// The relay only ever sees WireGuard ciphertext.
func (s *Server) handleRelay(w http.ResponseWriter, r *http.Request) {
	if !strings.EqualFold(r.Header.Get("Upgrade"), relay.UpgradeProtocol) {
		http.Error(w, "expected an Upgrade: "+relay.UpgradeProtocol+" request", http.StatusBadRequest)
		return
	}
	name := r.URL.Query().Get("device")
	if name == "" || !s.authorized(r, name) {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	s.mu.RLock()
	d, ok := s.net.Device(name)
	cut := ok && s.net.IsCutOff(d.PublicKey)
	s.mu.RUnlock()
	if !ok || cut {
		http.Error(w, "device unknown or cut off", http.StatusForbidden)
		return
	}
	key, err := wgtypes.ParseKey(d.PublicKey)
	if err != nil {
		http.Error(w, "device has no valid WireGuard key", http.StatusBadRequest)
		return
	}
	rw, err := relay.Accept(w)
	if err != nil {
		return
	}
	s.relay.Serve(key, rw)
}

// relayAllowed is the hub's forwarding rule.
func (s *Server) relayAllowed(from, to wgtypes.Key) bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	var a, b *Device
	for i := range s.net.Devices {
		switch s.net.Devices[i].PublicKey {
		case from.String():
			a = &s.net.Devices[i]
		case to.String():
			b = &s.net.Devices[i]
		}
	}
	if a == nil || b == nil || s.net.IsCutOff(a.PublicKey) || s.net.IsCutOff(b.PublicKey) {
		return false
	}
	return CanShareTunnel(s.net.Policy, *a, *b)
}
