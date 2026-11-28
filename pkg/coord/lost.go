package coord

import (
	"bytes"
	"crypto/ed25519"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/I232826/ratlines/pkg/cert"
)

// Lost mode (SHARING.md 9b). Any other device of the same owner may report
// a device lost or stolen: it's cut off at once (quarantined). A device cut
// off only because a sibling reported it may report that sibling back, so
// when two report each other both are cut off, and the owner key decides:
// a statement signed with it says which to keep. An admin can do both.
//
//	GET  /v1/lost                  the owner's lost devices (admin: all)
//	POST /v1/lost                  {device, reason}: report a sibling lost
//	POST /v1/lost/resolve          {statement {owner, keep, lost, at}, owner_cert, sig}
//	POST /v1/lost/owner-cert       the owner's device (signed): its owner certificate, so siblings know the key
//	POST /v1/lost/beacon           the lost device (signed, before it wipes): {beacon_key}
//	POST /v1/beacon/{beacon key}   {at, sealed, sig}: a report, signed by the beacon key
//	GET  /v1/lost/{name}/reports   the owner's devices (admin: any): sealed reports

// Lost is a device reported lost or stolen.
type Lost struct {
	Name       string    `json:"name"`
	PublicKey  string    `json:"public_key"`
	Owner      string    `json:"owner,omitempty"`
	ReportedBy string    `json:"reported_by"` // a device's name, "owner key" or "admin"
	At         time.Time `json:"at"`
	Reason     string    `json:"reason,omitempty"`
	// BeaconKey is the key the device's reports are signed with, given
	// before it wiped its keys.
	BeaconKey string `json:"beacon_key,omitempty"`
	// ReportTo are further addresses the owner chose (their own beacon
	// sinks, HTTP); ReportDNS are domains whose DNS server is a sink of
	// theirs ("lost.example.org", or "lost.example.org@host:53" to ask
	// that server directly): the fallback where only DNS gets out.
	ReportTo  []string `json:"report_to,omitempty"`
	ReportDNS []string `json:"report_dns,omitempty"`
	// Reports are what the beacon sent (sealed to the owner key), newest
	// last; kept out of devices' views.
	Reports []BeaconReport `json:"reports,omitempty"`
}

// BeaconReport is one report from a lost device.
type BeaconReport struct {
	At     time.Time `json:"at"`
	From   string    `json:"from"` // the address it came from, as the coordinator saw it
	Sealed []byte    `json:"sealed"`
}

const maxReports = 50

// LostStatement is what the owner key signs to settle who's lost.
type LostStatement struct {
	Owner string   `json:"owner"`
	Keep  []string `json:"keep,omitempty"`
	Lost  []string `json:"lost,omitempty"`
	At    int64    `json:"at"`
}

// SignLostStatement signs st with the owner key.
func SignLostStatement(st LostStatement, key *cert.SigningIdentity) string {
	raw, _ := json.Marshal(st)
	return hex.EncodeToString(ed25519.Sign(key.Private, append([]byte("ratlines-lost\x00"), raw...)))
}

func (s *Server) handleLost(w http.ResponseWriter, r *http.Request) {
	switch {
	case r.URL.Path == "/v1/lost" && r.Method == http.MethodGet:
		s.lostList(w, r)
	case r.URL.Path == "/v1/lost" && r.Method == http.MethodPost:
		s.lostReport(w, r)
	case r.URL.Path == "/v1/lost/resolve" && r.Method == http.MethodPost:
		s.lostResolve(w, r)
	case r.URL.Path == "/v1/lost/owner-cert" && r.Method == http.MethodPost:
		s.publishOwnerCert(w, r)
	case r.URL.Path == "/v1/lost/beacon" && r.Method == http.MethodPost:
		s.lostBeacon(w, r)
	case strings.HasPrefix(r.URL.Path, "/v1/lost/") && strings.HasSuffix(r.URL.Path, "/reports") && r.Method == http.MethodGet:
		s.lostReports(w, r, strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/v1/lost/"), "/reports"))
	default:
		http.Error(w, "not found", http.StatusNotFound)
	}
}

func (s *Server) lostList(w http.ResponseWriter, r *http.Request) {
	p, err := s.principal(r)
	if err != nil {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	owner := ""
	if d, ok := s.net.Device(p.device); ok {
		owner = d.Owner
	}
	out := []Lost{}
	for _, l := range s.net.Lost {
		if p.admin || (owner != "" && l.Owner == owner) {
			l.Reports = nil
			out = append(out, l)
		}
	}
	writeJSONResp(w, out)
}

// markLost cuts a device off as lost (callers don't hold s.mu).
func (s *Server) markLost(d Device, by, reason string) Lost {
	l := Lost{Name: d.Name, PublicKey: d.PublicKey, Owner: d.Owner, ReportedBy: by, At: time.Now().UTC(), Reason: reason}
	s.mu.Lock()
	s.net.Lost = slices.DeleteFunc(s.net.Lost, func(x Lost) bool { return x.Name == d.Name })
	s.net.Lost = append(s.net.Lost, l)
	s.mu.Unlock()
	if !s.Quarantine(d.PublicKey, "lost: reported by "+by) {
		s.persist() // already cut off: keep the record anyway
	}
	s.broadcast(Event{Type: "lost", Data: map[string]string{"name": d.Name, "reported_by": by}})
	return l
}

func (s *Server) lostReport(w http.ResponseWriter, r *http.Request) {
	p, err := s.principal(r)
	if err != nil {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	var req struct {
		Device    string   `json:"device"`
		Reason    string   `json:"reason"`
		ReportTo  []string `json:"report_to"`
		ReportDNS []string `json:"report_dns"`
	}
	if json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&req) != nil || req.Device == "" {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	if len(req.ReportTo) > 5 || len(req.ReportDNS) > 3 {
		http.Error(w, "at most 5 addresses and 3 DNS domains", http.StatusBadRequest)
		return
	}
	for _, u := range req.ReportTo {
		if pu, err := url.Parse(u); err != nil || (pu.Scheme != "http" && pu.Scheme != "https") || pu.Host == "" {
			http.Error(w, "report_to wants http(s) addresses: "+u, http.StatusBadRequest)
			return
		}
	}
	for _, d := range req.ReportDNS {
		if dom, _, _ := strings.Cut(d, "@"); !strings.Contains(dom, ".") || len(dom) > 100 {
			http.Error(w, "report_dns wants a domain: "+d, http.StatusBadRequest)
			return
		}
	}
	s.mu.RLock()
	target, ok := s.net.Device(req.Device)
	reporter, rok := s.net.Device(p.device)
	var reportedMe bool
	for _, l := range s.net.Lost {
		reportedMe = reportedMe || (l.Name == p.device && l.ReportedBy == req.Device)
	}
	cutOff := rok && s.net.IsCutOff(reporter.PublicKey)
	s.mu.RUnlock()
	if !ok {
		http.Error(w, "no such device", http.StatusNotFound)
		return
	}
	by := "admin"
	if rok {
		by = reporter.Name
	}
	if !p.admin {
		switch {
		case !rok || reporter.Owner == "" || reporter.Owner != target.Owner:
			http.Error(w, "only the device's owner (from another of their devices) or an admin can report it lost", http.StatusForbidden)
			return
		case reporter.Name == target.Name:
			http.Error(w, "a device can't report itself lost", http.StatusBadRequest)
			return
		case cutOff && !reportedMe:
			http.Error(w, "this device is cut off", http.StatusForbidden)
			return
		}
		by = reporter.Name
	}
	l := s.markLost(target, by, req.Reason)
	if len(req.ReportTo)+len(req.ReportDNS) > 0 {
		s.mu.Lock()
		for i := range s.net.Lost {
			if s.net.Lost[i].Name == target.Name {
				s.net.Lost[i].ReportTo, s.net.Lost[i].ReportDNS = req.ReportTo, req.ReportDNS
				l = s.net.Lost[i]
			}
		}
		s.mu.Unlock()
		s.persist()
	}
	writeJSONResp(w, map[string]any{"lost": l, "mutual": reportedMe})
}

func (s *Server) lostResolve(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Statement LostStatement  `json:"statement"`
		OwnerCert cert.OwnerCert `json:"owner_cert"`
		Sig       string         `json:"sig"`
	}
	if json.NewDecoder(io.LimitReader(r.Body, 16384)).Decode(&req) != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	st := req.Statement
	if s.anchors == nil {
		http.Error(w, "this coordinator checks no certificates", http.StatusNotImplemented)
		return
	}
	if err := req.OwnerCert.Verify(*s.anchors); err != nil || req.OwnerCert.Owner != st.Owner {
		http.Error(w, "that isn't the owner's key", http.StatusForbidden)
		return
	}
	key, err := cert.ParsePublicKey(req.OwnerCert.Key)
	sig, _ := hex.DecodeString(req.Sig)
	raw, _ := json.Marshal(st)
	if err != nil || !ed25519.Verify(key, append([]byte("ratlines-lost\x00"), raw...), sig) {
		http.Error(w, "the statement's signature is invalid", http.StatusForbidden)
		return
	}
	if d := time.Since(time.Unix(st.At, 0)); d > maxClockSkew || d < -maxClockSkew {
		http.Error(w, "the statement is too old (or from the future)", http.StatusForbidden)
		return
	}
	if !s.replays.firstSeen(req.Sig, time.Unix(st.At, 0).Add(maxClockSkew)) {
		http.Error(w, "replayed statement", http.StatusForbidden)
		return
	}
	s.mu.RLock()
	devs := map[string]Device{}
	for _, n := range append(append([]string{}, st.Keep...), st.Lost...) {
		d, ok := s.net.Device(n)
		if !ok || d.Owner != st.Owner {
			s.mu.RUnlock()
			http.Error(w, n+" isn't one of the owner's devices", http.StatusForbidden)
			return
		}
		devs[n] = d
	}
	s.mu.RUnlock()
	for _, n := range st.Lost {
		s.markLost(devs[n], "owner key", "")
	}
	for _, n := range st.Keep {
		s.Restore(devs[n].PublicKey)
	}
	writeJSONResp(w, map[string]any{"kept": st.Keep, "lost": st.Lost})
}

// lostBeacon registers the key a lost device will report with. The device
// signs it with its own key, before it wipes that. A device wiping itself
// (autopanic) is lost from then on, too.
func (s *Server) lostBeacon(w http.ResponseWriter, r *http.Request) {
	p, err := s.principal(r)
	if err != nil || p.device == "" {
		http.Error(w, "unauthorized: the device itself registers its beacon", http.StatusUnauthorized)
		return
	}
	var req struct {
		BeaconKey string `json:"beacon_key"`
	}
	if json.NewDecoder(io.LimitReader(r.Body, 1024)).Decode(&req) != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	if _, err := cert.ParsePublicKey(req.BeaconKey); err != nil {
		http.Error(w, "bad beacon_key", http.StatusBadRequest)
		return
	}
	s.mu.RLock()
	d, ok := s.net.Device(p.device)
	listed := slices.ContainsFunc(s.net.Lost, func(l Lost) bool { return l.Name == p.device })
	s.mu.RUnlock()
	if !ok {
		http.Error(w, "unknown device", http.StatusNotFound)
		return
	}
	if !listed {
		s.markLost(d, "itself (autopanic)", "")
	}
	s.mu.Lock()
	for i := range s.net.Lost {
		if s.net.Lost[i].Name == p.device {
			s.net.Lost[i].BeaconKey = req.BeaconKey
		}
	}
	s.mu.Unlock()
	s.persist()
	w.WriteHeader(http.StatusNoContent)
}

// handleBeacon takes a report: anyone may send one, but only a signature
// by a registered beacon key is kept.
func (s *Server) handleBeacon(w http.ResponseWriter, r *http.Request) {
	key := strings.TrimPrefix(r.URL.Path, "/v1/beacon/")
	pub, err := cert.ParsePublicKey(key)
	if r.Method != http.MethodPost || err != nil {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	// A sink of the owner's relays reports it got (signed as that device):
	// they may be late, and come from where the sink saw them. (Checked
	// before reading the body: the signature covers it.)
	relay := ""
	if r.Header.Get(HeaderDeviceSignature) != "" {
		if p, err := s.principal(r); err == nil && p.device != "" {
			relay = p.device
		}
	}
	var req struct {
		At     int64  `json:"at"`
		Sealed []byte `json:"sealed"`
		Sig    []byte `json:"sig"`
		From   string `json:"from,omitempty"` // relayed by a sink: where it came from there
	}
	if json.NewDecoder(io.LimitReader(r.Body, 64<<10)).Decode(&req) != nil || len(req.Sealed) == 0 {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	from, _, _ := net.SplitHostPort(r.RemoteAddr)
	window := maxClockSkew
	if relay != "" {
		window = 7 * 24 * time.Hour
		from = req.From + " (via " + relay + ")"
	}
	at := time.Unix(req.At, 0)
	if d := time.Since(at); d > window || d < -maxClockSkew || !ed25519.Verify(pub, beaconMessage(req.At, req.Sealed), req.Sig) {
		http.Error(w, "unsigned or stale report", http.StatusForbidden)
		return
	}
	s.mu.Lock()
	found := false
	for i := range s.net.Lost {
		l := &s.net.Lost[i]
		if l.BeaconKey != key {
			continue
		}
		found = true
		if i := slices.IndexFunc(l.Reports, func(b BeaconReport) bool { return bytes.Equal(b.Sealed, req.Sealed) }); i >= 0 {
			if !strings.Contains(l.Reports[i].From, from) {
				l.Reports[i].From += "; also " + from // the same report by another way
			}
			break
		}
		if n := len(l.Reports); n > 0 && at.Sub(l.Reports[n-1].At) < 30*time.Second && at.After(l.Reports[n-1].At) {
			break // too often
		}
		l.Reports = append(l.Reports, BeaconReport{At: at.UTC(), From: from, Sealed: req.Sealed})
		if len(l.Reports) > maxReports {
			l.Reports = l.Reports[len(l.Reports)-maxReports:]
		}
	}
	s.mu.Unlock()
	if !found {
		http.Error(w, "no lost device has that beacon", http.StatusNotFound)
		return
	}
	s.persist()
	s.broadcast(Event{Type: "beacon", Data: map[string]string{"beacon_key": key}})
	w.WriteHeader(http.StatusNoContent)
}

// beaconMessage matches beacon.SignedMessage (coord doesn't import beacon).
func beaconMessage(at int64, sealed []byte) []byte {
	m := binary.BigEndian.AppendUint64([]byte("ratlines-beacon\x00"), uint64(at))
	return append(m, sealed...)
}

func (s *Server) lostReports(w http.ResponseWriter, r *http.Request, name string) {
	p, err := s.principal(r)
	if err != nil {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	owner := ""
	if d, ok := s.net.Device(p.device); ok {
		owner = d.Owner
	}
	for _, l := range s.net.Lost {
		if l.Name == name && (p.admin || (owner != "" && l.Owner == owner)) {
			writeJSONResp(w, append([]BeaconReport{}, l.Reports...))
			return
		}
	}
	http.Error(w, "no such lost device", http.StatusNotFound)
}

// publishOwnerCert stores an owner's certificate, sent by one of the
// owner's devices (the main device, which holds it).
func (s *Server) publishOwnerCert(w http.ResponseWriter, r *http.Request) {
	p, err := s.principal(r)
	if err != nil || p.device == "" {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	var oc cert.OwnerCert
	if json.NewDecoder(io.LimitReader(r.Body, 8192)).Decode(&oc) != nil || s.anchors == nil || oc.Verify(*s.anchors) != nil {
		http.Error(w, "not an owner certificate of this network", http.StatusBadRequest)
		return
	}
	s.mu.Lock()
	d, ok := s.net.Device(p.device)
	if !ok || d.Owner != oc.Owner {
		s.mu.Unlock()
		http.Error(w, "only the owner's own devices publish it", http.StatusForbidden)
		return
	}
	s.net.OwnerCerts = slices.DeleteFunc(s.net.OwnerCerts, func(x cert.OwnerCert) bool { return x.Owner == oc.Owner })
	s.net.OwnerCerts = append(s.net.OwnerCerts, oc)
	s.mu.Unlock()
	s.persist()
	w.WriteHeader(http.StatusNoContent)
}
