package coord

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"slices"
	"strings"
	"time"
)

// Community alerts (SHARING.md 9b): the owner of a lost device asks people
// whether they recognise where it is. The owner picks the audience: their
// own devices, or (if the network's profile allows community alerts) the
// whole network. Replies are sealed to the owner key the alert names, so
// only the owner reads them. Every alert names who raised it.
//
//	GET    /v1/alerts                 alerts this device may see (admin: all)
//	POST   /v1/alerts                 {device, message, audience}: raise one
//	PUT    /v1/alerts/{id}            {message}: update it (the owner's devices)
//	DELETE /v1/alerts/{id}            close it (the owner's devices)
//	POST   /v1/alerts/{id}/replies    {sealed}: a reply, sealed to the owner key
//	GET    /v1/alerts/{id}/replies    the owner's devices: the sealed replies

// Alert asks about a lost device.
type Alert struct {
	ID        string    `json:"id"`
	Device    string    `json:"device"`
	Owner     string    `json:"owner"`
	OwnerName string    `json:"owner_name,omitempty"`
	OwnerKey  string    `json:"owner_key"` // replies are sealed to it
	Message   string    `json:"message"`
	Audience  string    `json:"audience"` // "own" or "network"
	RaisedBy  string    `json:"raised_by"`
	At        time.Time `json:"at"`
	Updated   time.Time `json:"updated"`
	Replies   []Reply   `json:"replies,omitempty"` // kept out of devices' views
}

// Reply is a sealed answer to an alert.
type Reply struct {
	At     time.Time `json:"at"`
	From   string    `json:"from"` // the replying device
	Sealed []byte    `json:"sealed"`
}

// sees reports whether a device of owner sees an alert.
func (a Alert) sees(owner string) bool {
	return a.Audience == "network" || (owner != "" && owner == a.Owner)
}

func (s *Server) handleAlerts(w http.ResponseWriter, r *http.Request) {
	p, err := s.principal(r)
	if err != nil || (p.device == "" && !p.admin) {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	s.mu.RLock()
	me, _ := s.net.Device(p.device)
	cut := p.device != "" && s.net.IsCutOff(me.PublicKey)
	s.mu.RUnlock()
	if cut {
		http.Error(w, "this device is cut off", http.StatusForbidden)
		return
	}
	rest := strings.Trim(strings.TrimPrefix(r.URL.Path, "/v1/alerts"), "/")
	id, action, _ := strings.Cut(rest, "/")
	switch {
	case rest == "" && r.Method == http.MethodGet:
		s.mu.RLock()
		out := []Alert{}
		for _, a := range s.net.Alerts {
			if p.admin || a.sees(me.Owner) {
				a.Replies = nil
				out = append(out, a)
			}
		}
		s.mu.RUnlock()
		writeJSONResp(w, out)
	case rest == "" && r.Method == http.MethodPost:
		s.alertRaise(w, r, p.admin, me)
	case id != "" && action == "" && (r.Method == http.MethodPut || r.Method == http.MethodDelete):
		s.alertChange(w, r, id, me)
	case id != "" && action == "replies" && r.Method == http.MethodPost:
		var req struct {
			Sealed []byte `json:"sealed"`
		}
		if json.NewDecoder(io.LimitReader(r.Body, 16384)).Decode(&req) != nil || len(req.Sealed) == 0 || p.device == "" {
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		s.mu.Lock()
		i := slices.IndexFunc(s.net.Alerts, func(a Alert) bool { return a.ID == id })
		if i < 0 || !s.net.Alerts[i].sees(me.Owner) {
			s.mu.Unlock()
			http.Error(w, "no such alert", http.StatusNotFound)
			return
		}
		a := &s.net.Alerts[i]
		if len(a.Replies) >= 200 {
			a.Replies = a.Replies[1:]
		}
		a.Replies = append(a.Replies, Reply{At: time.Now().UTC(), From: p.device, Sealed: req.Sealed})
		s.mu.Unlock()
		s.persist()
		s.broadcast(Event{Type: "alert_reply", Data: map[string]string{"id": id}})
		w.WriteHeader(http.StatusNoContent)
	case id != "" && action == "replies" && r.Method == http.MethodGet:
		s.mu.RLock()
		defer s.mu.RUnlock()
		for _, a := range s.net.Alerts {
			if a.ID == id && (p.admin || (me.Owner != "" && me.Owner == a.Owner)) {
				writeJSONResp(w, append([]Reply{}, a.Replies...))
				return
			}
		}
		http.Error(w, "no such alert", http.StatusNotFound)
	default:
		http.Error(w, "not found", http.StatusNotFound)
	}
}

func (s *Server) alertRaise(w http.ResponseWriter, r *http.Request, admin bool, me Device) {
	var req struct {
		Device   string `json:"device"`
		Message  string `json:"message"`
		Audience string `json:"audience"`
	}
	if json.NewDecoder(io.LimitReader(r.Body, 8192)).Decode(&req) != nil || req.Device == "" || len(req.Message) > 2000 {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	s.mu.RLock()
	d, ok := s.net.Device(req.Device)
	isLost := slices.ContainsFunc(s.net.Lost, func(l Lost) bool { return l.Name == req.Device })
	community := s.net.Policy.Profile.Features().CommunityAlerts
	var ownerKey string
	for _, oc := range s.net.OwnerCerts {
		if oc.Owner == d.Owner {
			ownerKey = oc.Key
		}
	}
	s.mu.RUnlock()
	switch {
	case !ok:
		http.Error(w, "no such device", http.StatusNotFound)
		return
	case !admin && (me.Owner == "" || me.Owner != d.Owner):
		http.Error(w, "only the device's owner raises an alert for it", http.StatusForbidden)
		return
	case !isLost:
		http.Error(w, "report the device lost first", http.StatusConflict)
		return
	case ownerKey == "":
		http.Error(w, "the owner's certificate isn't published yet (the main device publishes it): replies couldn't be sealed", http.StatusConflict)
		return
	}
	switch req.Audience {
	case "", "own":
		req.Audience = "own"
	case "network":
		if !community {
			http.Error(w, "this network's profile keeps alerts to the owner's own devices", http.StatusForbidden)
			return
		}
	default:
		http.Error(w, "audience is own or network", http.StatusBadRequest)
		return
	}
	b := make([]byte, 8)
	rand.Read(b)
	now := time.Now().UTC()
	a := Alert{ID: hex.EncodeToString(b), Device: d.Name, Owner: d.Owner, OwnerName: d.OwnerName, OwnerKey: ownerKey,
		Message: req.Message, Audience: req.Audience, RaisedBy: me.Name, At: now, Updated: now}
	if a.RaisedBy == "" {
		a.RaisedBy = "admin"
	}
	s.mu.Lock()
	s.net.Alerts = append(s.net.Alerts, a)
	s.mu.Unlock()
	s.persist()
	s.broadcast(Event{Type: "alert", Data: map[string]string{"id": a.ID, "device": a.Device}})
	writeJSONResp(w, a)
}

func (s *Server) alertChange(w http.ResponseWriter, r *http.Request, id string, me Device) {
	var req struct {
		Message string `json:"message"`
	}
	if r.Method == http.MethodPut && (json.NewDecoder(io.LimitReader(r.Body, 8192)).Decode(&req) != nil || len(req.Message) > 2000) {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	s.mu.Lock()
	i := slices.IndexFunc(s.net.Alerts, func(a Alert) bool { return a.ID == id })
	if i < 0 || me.Owner == "" || s.net.Alerts[i].Owner != me.Owner {
		s.mu.Unlock()
		http.Error(w, "no such alert of yours", http.StatusNotFound)
		return
	}
	if r.Method == http.MethodDelete {
		s.net.Alerts = slices.Delete(s.net.Alerts, i, i+1)
	} else {
		s.net.Alerts[i].Message, s.net.Alerts[i].Updated = req.Message, time.Now().UTC()
	}
	s.mu.Unlock()
	s.persist()
	s.broadcast(Event{Type: "alert", Data: map[string]string{"id": id}})
	w.WriteHeader(http.StatusNoContent)
}
