package coord

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/I232826/Ratlines/pkg/roles"
)

// Exclusive resources (roles.Resource): bookings, and who holds each
// resource now.
//
//	GET    /v1/resources        the resources this device's owner may book,
//	                            with the current hold and the bookings
//	POST   /v1/bookings         {"resource", "from" (RFC 3339, default now), "minutes"}
//	DELETE /v1/bookings/{id}    release a booking (its owner, or an admin)
//	GET    /v1/admin/resources  every resource (admins)
//
// The machine itself reports presence (local input) and whether its owner
// offers it (volunteer mode); gateways report when each user last moved
// traffic, for idle release. From all that the coordinator computes
// Policy.Holds, which every device gets with the network: gateways forward
// a resource's shares only to its holder.

// Presence is what a resource's machine reports about itself.
type Presence struct {
	// LastInput is the last local (physical) input; zero if unknown.
	LastInput time.Time `json:"last_input,omitempty"`
	// Offer: the owner offers the machine to others (volunteer mode).
	Offer bool `json:"offer"`
}

func newBookingID() string {
	b := make([]byte, 6)
	rand.Read(b)
	return hex.EncodeToString(b)
}

// classIndex is a booking's class's priority (lower is higher), or a
// large number if the class no longer exists.
func classIndex(r roles.Resource, class string) int {
	for i, c := range r.Classes {
		if c.Name == class {
			return i
		}
	}
	return 1 << 20
}

func (s *Server) hostOwnerOf(r roles.Resource) string {
	if d, ok := s.net.Device(r.Device); ok {
		return d.Owner
	}
	return ""
}

// present reports whether someone is at r's machine.
func (s *Server) present(r roles.Resource, now time.Time) bool {
	if r.Presence == "ignore" {
		return false
	}
	p, ok := s.presence[r.Device]
	return ok && !p.LastInput.IsZero() && now.Sub(p.LastInput) < r.PresenceWindow()
}

// offered reports whether r is open to classes below the first.
func (s *Server) offered(r roles.Resource, now time.Time) bool {
	if !r.Volunteer {
		return true
	}
	p, ok := s.presence[r.Device]
	return ok && p.Offer && !s.present(r, now)
}

// lastActive is when any of owner's devices last moved traffic through
// a gateway.
func (s *Server) lastActive(owner string) time.Time {
	var t time.Time
	for _, d := range s.net.Devices {
		if roles.MemberKey(d.Member()) != owner {
			continue
		}
		if a := s.activity[d.MeshIP]; a.After(t) {
			t = a
		}
	}
	return t
}

func (s *Server) endBooking(i int, now time.Time, reason string) {
	t := now
	s.net.Bookings[i].Ended, s.net.Bookings[i].Reason = &t, reason
}

// refreshHolds recomputes Policy.Holds at now, ending sessions that went
// idle or whose volunteer took the machine back. Callers hold s.mu.
// It reports whether the holds changed.
func (s *Server) refreshHolds(now time.Time) bool {
	var holds []roles.Hold
	changed := false
	// Old bookings go after 60 days.
	keep := s.net.Bookings[:0]
	for _, b := range s.net.Bookings {
		if now.Sub(b.Until) < 60*24*time.Hour {
			keep = append(keep, b)
		}
	}
	s.net.Bookings = keep
	for _, r := range s.net.Policy.Resources {
		if s.extendIfUnwanted(r, now) {
			changed = true
		}
		if s.serveLine(r, now) {
			changed = true
		}
	}
	for _, r := range s.net.Policy.Resources {
		for {
			best := -1
			for i, b := range s.net.Bookings {
				if b.Resource != r.Name || !b.Active(now) {
					continue
				}
				ci := classIndex(r, b.Class)
				// Volunteer mode: the owner taking the machine back ends
				// everyone else's session.
				if ci > 0 && !s.offered(r, now) {
					s.endBooking(i, now, "the machine's owner took it back")
					changed = true
					continue
				}
				if best < 0 {
					best = i
					continue
				}
				bb := s.net.Bookings[best]
				bi := classIndex(r, bb.Class)
				if ci < bi || (ci == bi && (b.From.Before(bb.From) || (b.From.Equal(bb.From) && b.Created.Before(bb.Created)))) {
					best = i
				}
			}
			if best < 0 {
				break
			}
			// Someone at the machine keeps it from others; the machine's
			// own owner comes first all the same (it's theirs, and most
			// likely it's them at it).
			if s.present(r, now) && s.net.Bookings[best].Owner != s.hostOwnerOf(r) {
				break
			}
			b := s.net.Bookings[best]
			// A higher class's session ends the one it took over from.
			for i, o := range s.net.Bookings {
				if _, was := s.holdSince[o.ID]; was && o.ID != b.ID && o.Resource == r.Name && o.Ended == nil {
					s.endBooking(i, now, "a higher-priority booking started")
					delete(s.holdSince, o.ID)
					changed = true
				}
			}
			since, ok := s.holdSince[b.ID]
			if !ok {
				since = now
				s.holdSince[b.ID] = now
			}
			if idle := r.IdleRelease(); idle > 0 {
				last := s.lastActive(b.Owner)
				if last.Before(since) {
					last = since
				}
				if now.Sub(last) >= idle {
					s.endBooking(best, now, "idle")
					changed = true
					continue
				}
			}
			h := roles.Hold{Resource: r.Name, Owner: b.Owner, Class: b.Class, Booking: b.ID, Since: since, Until: b.Until}
			bi := classIndex(r, b.Class)
			for _, o := range s.net.Bookings {
				if o.Resource == r.Name && o.Ended == nil && o.ID != b.ID && classIndex(r, o.Class) < bi && o.From.After(now) && o.From.Before(h.Until) {
					h.Until = o.From
				}
			}
			holds = append(holds, h)
			break
		}
	}
	for id := range s.holdSince {
		held := false
		for _, h := range holds {
			held = held || h.Booking == id
		}
		if !held {
			delete(s.holdSince, id)
		}
	}
	if !holdsEqual(holds, s.net.Policy.Holds) {
		changed = true
	}
	s.net.Policy.Holds = holds
	return changed
}

func holdsEqual(a, b []roles.Hold) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i].Booking != b[i].Booking || !a[i].Until.Equal(b[i].Until) {
			return false
		}
	}
	return true
}

// RefreshHolds recomputes the holds (the watchdog calls it).
func (s *Server) RefreshHolds(now time.Time) {
	s.mu.Lock()
	changed := s.refreshHolds(now)
	s.mu.Unlock()
	if changed {
		_ = s.saveState()
		s.broadcast(Event{Type: "holds"})
	}
}

// weekOf is the ISO week of t, as "2006-W01".
func weekOf(t time.Time) string {
	y, w := t.ISOWeek()
	return time.Date(y, 1, 1, 0, 0, 0, 0, time.UTC).Format("2006") + "-W" + twoDigits(w)
}

func twoDigits(n int) string { return string([]byte{byte('0' + n/10), byte('0' + n%10)}) }

// bookedHours is what owner has booked of r in class during t's week
// (ended bookings count until they ended).
func (s *Server) bookedHours(r roles.Resource, owner, class string, t time.Time) float64 {
	week := weekOf(t)
	h := 0.0
	for _, b := range s.net.Bookings {
		if b.Resource != r.Name || b.Owner != owner || b.Class != class || weekOf(b.From) != week {
			continue
		}
		end := b.Until
		if b.Ended != nil && b.Ended.Before(end) {
			end = *b.Ended
		}
		if end.After(b.From) {
			h += end.Sub(b.From).Hours()
		}
	}
	return h
}

// ResourceView is one resource as a device's owner sees it.
type ResourceView struct {
	roles.Resource
	Host      string        `json:"host"`
	MyClass   string        `json:"my_class,omitempty"` // "" for an admin who can't book it
	Hold      *HoldView     `json:"hold,omitempty"`
	Present   bool          `json:"present"`
	Offered   bool          `json:"offered"`
	Bookings  []BookingView `json:"bookings"`
	WeekHours float64       `json:"my_week_hours"`
	// MonthHours is how long the caller had it this month (what a price
	// per hour is charged for); CreditLeft what their credit still covers,
	// in cents, when it has a price.
	MonthHours float64          `json:"my_month_hours"`
	CreditLeft *int64           `json:"my_credit_left,omitempty"`
	Shares     []roles.Netshare `json:"share_details"`
	// Line is who waits for a turn, in order.
	Line []LineView `json:"line"`
}

// LineView is a place in line as people see it.
type LineView struct {
	Who   string    `json:"who"`
	Mine  bool      `json:"mine"`
	Since time.Time `json:"since"`
}

// HoldView is a hold with the holder as people see them.
type HoldView struct {
	roles.Hold
	Who  string `json:"who"`
	Mine bool   `json:"mine"`
}

// BookingView is a booking with its owner as people see them.
type BookingView struct {
	roles.Booking
	Who  string `json:"who"`
	Mine bool   `json:"mine"`
}

func (s *Server) resourceView(r roles.Resource, me string, myClass int, now time.Time) ResourceView {
	names := s.upkeepNames()
	who := func(o string) string {
		if n, ok := names[o]; ok {
			return n
		}
		return o
	}
	v := ResourceView{Resource: r, Host: r.Device, Present: s.present(r, now), Offered: s.offered(r, now), Bookings: []BookingView{}}
	if myClass >= 0 {
		v.MyClass = r.Classes[myClass].Name
		v.WeekHours = s.bookedHours(r, me, v.MyClass, now)
		a, b := monthRange(now)
		v.MonthHours = s.hoursUsed(r.Name, me, a, b, now)
		if r.PricePerHour > 0 && myClass > 0 {
			left := s.creditLeft(r, me, now)
			v.CreditLeft = &left
		}
	}
	if h, ok := s.net.Policy.HoldOf(r.Name); ok {
		v.Hold = &HoldView{Hold: h, Who: who(h.Owner), Mine: h.Owner == me}
	}
	for _, b := range s.net.Bookings {
		if b.Resource == r.Name && b.Ended == nil && b.Until.After(now) {
			v.Bookings = append(v.Bookings, BookingView{Booking: b, Who: who(b.Owner), Mine: b.Owner == me})
		}
	}
	sort.Slice(v.Bookings, func(i, j int) bool { return v.Bookings[i].From.Before(v.Bookings[j].From) })
	v.Line = []LineView{}
	for _, e := range s.net.Line {
		if e.Resource == r.Name {
			v.Line = append(v.Line, LineView{Who: who(e.Owner), Mine: e.Owner == me, Since: e.Since})
		}
	}
	for _, sn := range r.Shares {
		if sh, ok := s.net.Policy.Share(sn); ok {
			if sh.Address == "" && sh.Kind != roles.ShareSubnet && sh.Kind != roles.ShareExit {
				sh.Address = sh.ShareAddress().String()
			}
			v.Shares = append(v.Shares, sh)
		}
	}
	return v
}

func (s *Server) handleResources(w http.ResponseWriter, r *http.Request) {
	p, err := s.principal(r)
	if err != nil {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	now := time.Now()
	s.mu.Lock()
	s.refreshHolds(now)
	out := []ResourceView{}
	me := ""
	var m roles.Member
	if d, ok := s.net.Device(p.device); ok {
		m = d.Member()
		me = roles.MemberKey(m)
	}
	for _, res := range s.net.Policy.Resources {
		ci := -1
		if me != "" {
			ci = res.ClassOf(m, s.hostOwnerOf(res))
		}
		if ci < 0 && !p.admin && res.Device != p.device {
			continue
		}
		out = append(out, s.resourceView(res, me, ci, now))
	}
	s.mu.Unlock()
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(out)
}

func (s *Server) handleBookings(w http.ResponseWriter, r *http.Request) {
	p, err := s.principal(r)
	if err != nil {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	now := time.Now()
	switch {
	case r.Method == http.MethodPost && r.URL.Path == "/v1/bookings":
		var req struct {
			Resource string    `json:"resource"`
			From     time.Time `json:"from"`
			Minutes  int       `json:"minutes"`
			Line     bool      `json:"line"` // get in line for the next turn
		}
		if err := json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&req); err != nil || req.Resource == "" {
			http.Error(w, "bad request: resource required", http.StatusBadRequest)
			return
		}
		s.mu.Lock()
		var b any
		var status int
		var msg string
		if req.Line {
			b, status, msg = s.joinLine(p, req.Resource, now)
		} else {
			b, status, msg = s.book(p, req.Resource, req.From, req.Minutes, now)
		}
		s.mu.Unlock()
		if status != http.StatusOK {
			http.Error(w, msg, status)
			return
		}
		_ = s.saveState()
		s.broadcast(Event{Type: "holds"})
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(b)
	case r.Method == http.MethodDelete && strings.HasPrefix(r.URL.Path, "/v1/bookings/"):
		id := strings.TrimPrefix(r.URL.Path, "/v1/bookings/")
		s.mu.Lock()
		found := false
		if res, ok := strings.CutPrefix(id, "line:"); ok { // leave the line
			if d, ok := s.net.Device(p.device); ok {
				me := roles.MemberKey(d.Member())
				n := len(s.net.Line)
				s.net.Line = slices.DeleteFunc(s.net.Line, func(e LineEntry) bool { return e.Resource == res && e.Owner == me })
				found = len(s.net.Line) < n
			}
		}
		for i, b := range s.net.Bookings {
			if b.ID != id || b.Ended != nil {
				continue
			}
			mine := false
			if d, ok := s.net.Device(p.device); ok {
				mine = roles.MemberKey(d.Member()) == b.Owner
			}
			if !mine && !p.admin {
				s.mu.Unlock()
				http.Error(w, "not your booking", http.StatusForbidden)
				return
			}
			if b.From.After(now) {
				s.net.Bookings[i].Until = s.net.Bookings[i].From // never started
			}
			s.endBooking(i, now, "released")
			found = true
		}
		s.refreshHolds(now)
		s.mu.Unlock()
		if !found {
			http.Error(w, "no such booking", http.StatusNotFound)
			return
		}
		_ = s.saveState()
		s.broadcast(Event{Type: "holds"})
		w.WriteHeader(http.StatusNoContent)
	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

// book makes a booking for p's owner. Callers hold s.mu.
func (s *Server) book(p *principal, resource string, from time.Time, minutes int, now time.Time) (roles.Booking, int, string) {
	res, ok := s.net.Policy.Resource(resource)
	if !ok {
		return roles.Booking{}, http.StatusNotFound, "no such resource"
	}
	d, ok := s.net.Device(p.device)
	if !ok {
		return roles.Booking{}, http.StatusForbidden, "bookings are made by a device (its owner books)"
	}
	m := d.Member()
	owner := roles.MemberKey(m)
	ci := res.ClassOf(m, s.hostOwnerOf(res))
	if ci < 0 {
		return roles.Booking{}, http.StatusForbidden, "you're in none of this resource's classes"
	}
	class := res.Classes[ci]
	if from.IsZero() || from.Before(now) {
		from = now
	}
	if minutes <= 0 {
		minutes = 60
	}
	length := time.Duration(minutes) * time.Minute
	if turn := time.Duration(res.TurnMinutes) * time.Minute; turn > 0 && ci > 0 {
		if length > turn {
			return roles.Booking{}, http.StatusBadRequest, "a turn is at most " + turn.String()
		}
		until := from.Add(length)
		othersWait := slices.ContainsFunc(s.net.Line, func(e LineEntry) bool { return e.Resource == res.Name && e.Owner != owner })
		for _, b := range s.net.Bookings {
			if othersWait && b.Resource == res.Name && b.Owner == owner && b.Ended == nil &&
				b.Until.Add(turn).After(from) && until.Add(turn).After(b.From) {
				return roles.Booking{}, http.StatusConflict, "others are waiting: your turns stay one turn apart, so they get theirs in between"
			}
		}
	}
	if length > res.MaxSession() {
		return roles.Booking{}, http.StatusBadRequest, "longer than the longest session (" + res.MaxSession().String() + ")"
	}
	if ci > 0 && res.Volunteer && !from.After(now) && !s.offered(res, now) {
		return roles.Booking{}, http.StatusConflict, "its owner isn't offering it right now"
	}
	// A booking that would end someone's session now gives them notice.
	if h, held := s.net.Policy.HoldOf(res.Name); held && h.Owner != owner && classIndex(res, h.Class) > ci && from.Before(now.Add(res.Warn())) {
		from = now.Add(res.Warn())
	}
	until := from.Add(length)
	for _, b := range s.net.Bookings {
		if b.Resource != res.Name || b.Ended != nil || !b.From.Before(until) || !from.Before(b.Until) {
			continue
		}
		if b.Owner == owner {
			return roles.Booking{}, http.StatusConflict, "you already have it booked then"
		}
		if classIndex(res, b.Class) <= ci {
			return roles.Booking{}, http.StatusConflict, "already booked then (" + b.From.UTC().Format(time.RFC3339) + " to " + b.Until.UTC().Format(time.RFC3339) + ")"
		}
	}
	if h := class.HoursFor(owner); h > 0 && s.bookedHours(res, owner, class.Name, from)+length.Hours() > h+1e-9 {
		return roles.Booking{}, http.StatusConflict, "that's over your weekly hours for this class"
	}
	if why := s.guestRefusal(res, owner, ci, from, until, now); why != "" {
		return roles.Booking{}, http.StatusConflict, why
	}
	b := roles.Booking{ID: newBookingID(), Resource: res.Name, Owner: owner, Class: class.Name, From: from, Until: until, Created: now}
	s.net.Bookings = append(s.net.Bookings, b)
	s.refreshHolds(now)
	return b, http.StatusOK, ""
}

func (s *Server) handleAdminResources(w http.ResponseWriter, r *http.Request) {
	if !s.adminAuthorized(r) {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	now := time.Now()
	s.mu.Lock()
	s.refreshHolds(now)
	out := []ResourceView{}
	for _, res := range s.net.Policy.Resources {
		out = append(out, s.resourceView(res, "", -1, now))
	}
	s.mu.Unlock()
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(out)
}

// notePresence records what a machine and a gateway reported. Callers hold s.mu.
func (s *Server) notePresence(device string, p *Presence, activity map[string]time.Time, now time.Time) {
	if p != nil {
		if p.LastInput.After(now) {
			p.LastInput = now
		}
		s.presence[device] = *p
	}
	for ip, t := range activity {
		if t.After(now) {
			t = now
		}
		// Only what this gateway forwards for: it can't speak for others.
		if t.After(s.activity[ip]) {
			s.activity[ip] = t
		}
	}
}

// gatewaysResource reports whether device is the gateway of a resource's share.
func (s *Server) gatewaysResource(device string) bool {
	for _, r := range s.net.Policy.Resources {
		for _, sn := range r.Shares {
			if sh, ok := s.net.Policy.Share(sn); ok && sh.Via == device {
				return true
			}
		}
	}
	return false
}

// mergeOffers replaces what device offered before with offers. Invalid
// offers are refused whole (the old ones stay). Callers hold s.mu. It
// reports whether anything changed.
func (s *Server) mergeOffers(device string, o Offers) bool {
	if len(o.Netshares) > 64 || len(o.Grants) > 256 || len(o.Resources) > 4 {
		return false
	}
	for i := range o.Resources {
		// A machine shares only itself.
		o.Resources[i].Device, o.Resources[i].OfferedBy = device, device
	}
	for i := range o.Netshares {
		o.Netshares[i].OfferedBy = device
	}
	for i := range o.Grants {
		o.Grants[i].IssuedBy = device
	}
	if err := roles.ValidateOffers(device, o.Netshares, o.Grants); err != nil {
		return false
	}
	np := s.net.Policy
	np.Netshares, np.Grants, np.Resources = nil, nil, nil
	for _, r := range s.net.Policy.Resources {
		if r.OfferedBy != device {
			np.Resources = append(np.Resources, r)
		}
	}
	np.Resources = append(np.Resources, o.Resources...)
	for _, sh := range s.net.Policy.Netshares {
		if sh.OfferedBy != device {
			np.Netshares = append(np.Netshares, sh)
		}
	}
	for _, g := range s.net.Policy.Grants {
		if g.IssuedBy != device {
			np.Grants = append(np.Grants, g)
		}
	}
	np.Netshares = append(np.Netshares, o.Netshares...)
	np.Grants = append(np.Grants, o.Grants...)
	if np.Validate() != nil {
		return false
	}
	old, _ := json.Marshal(struct{ A, B, C any }{s.net.Policy.Netshares, s.net.Policy.Grants, s.net.Policy.Resources})
	now, _ := json.Marshal(struct{ A, B, C any }{np.Netshares, np.Grants, np.Resources})
	if string(old) == string(now) {
		return false
	}
	s.net.Policy = np
	return true
}

// joinLine puts the caller in line for res's next turn. Callers hold s.mu.
func (s *Server) joinLine(p *principal, resource string, now time.Time) (LineEntry, int, string) {
	res, ok := s.net.Policy.Resource(resource)
	if !ok {
		return LineEntry{}, http.StatusNotFound, "no such resource"
	}
	if res.TurnMinutes <= 0 {
		return LineEntry{}, http.StatusBadRequest, "this machine isn't shared in turns: book a time"
	}
	d, ok := s.net.Device(p.device)
	if !ok {
		return LineEntry{}, http.StatusForbidden, "bookings are made by a device (its owner books)"
	}
	m := d.Member()
	owner := roles.MemberKey(m)
	ci := res.ClassOf(m, s.hostOwnerOf(res))
	if ci < 0 {
		return LineEntry{}, http.StatusForbidden, "you're in none of this resource's classes"
	}
	for _, e := range s.net.Line {
		if e.Resource == res.Name && e.Owner == owner {
			return LineEntry{}, http.StatusConflict, "you're in line already"
		}
	}
	e := LineEntry{Resource: res.Name, Owner: owner, Class: res.Classes[ci].Name, Since: now}
	s.net.Line = append(s.net.Line, e)
	s.refreshHolds(now)
	return e, http.StatusOK, ""
}

// serveLine gives the machine to the first in line when nobody holds it:
// a turn from now, ended early by the next booking. Callers hold s.mu.
func (s *Server) serveLine(r roles.Resource, now time.Time) bool {
	turn := time.Duration(r.TurnMinutes) * time.Minute
	if turn <= 0 || s.present(r, now) {
		return false
	}
	next := now.Add(turn)
	for _, b := range s.net.Bookings {
		if b.Resource != r.Name || b.Ended != nil {
			continue
		}
		if b.Active(now) {
			return false // someone has it
		}
		if b.From.After(now) && b.From.Before(next) {
			next = b.From
		}
	}
	if next.Sub(now) < 5*time.Minute {
		return false // too short a turn before the next booking
	}
	for i, e := range s.net.Line {
		if e.Resource != r.Name {
			continue
		}
		if classIndex(r, e.Class) > 0 && r.Volunteer && !s.offered(r, now) {
			return false // waits until the owner offers it
		}
		until, _ := s.guestUntil(r, e.Owner, classIndex(r, e.Class), now, next, now)
		if until.Sub(now) < 5*time.Minute {
			continue // closed now, or out of credit: the next in line
		}
		s.net.Line = slices.Delete(s.net.Line, i, i+1)
		s.net.Bookings = append(s.net.Bookings, roles.Booking{ID: newBookingID(), Resource: r.Name, Owner: e.Owner, Class: e.Class,
			From: now, Until: until, Created: now})
		return true
	}
	return false
}

// extendWindow is how close to its end a session is extended.
const extendWindow = 2 * time.Minute

// extendIfUnwanted keeps a session going while nobody else wants the
// machine: shortly before it ends, if nobody else waits in line and no
// one else's booking follows, it gets another block (a turn, or the
// longest session), cut short by the next booking. Callers hold s.mu.
func (s *Server) extendIfUnwanted(r roles.Resource, now time.Time) bool {
	block := r.MaxSession()
	if r.TurnMinutes > 0 {
		block = time.Duration(r.TurnMinutes) * time.Minute
	}
	for i, b := range s.net.Bookings {
		if b.Resource != r.Name || !b.Active(now) || b.Until.Sub(now) > extendWindow {
			continue
		}
		if slices.ContainsFunc(s.net.Line, func(e LineEntry) bool { return e.Resource == r.Name && e.Owner != b.Owner }) {
			return false // someone else waits: the turn ends
		}
		until := b.Until.Add(block)
		for _, o := range s.net.Bookings {
			if o.Resource == r.Name && o.ID != b.ID && o.Ended == nil && o.Until.After(b.Until) && o.From.Before(until) {
				if o.Owner != b.Owner && !o.From.After(b.Until) {
					return false // someone else's booking starts right then
				}
				if o.Owner != b.Owner {
					until = o.From
				}
			}
		}
		ci := classIndex(r, b.Class)
		until, _ = s.guestUntil(r, b.Owner, ci, b.Until, until, now)
		if ci >= 0 {
			if c := r.Classes[ci]; c.HoursFor(b.Owner) > 0 && s.bookedHours(r, b.Owner, c.Name, now)+until.Sub(b.Until).Hours() > c.HoursFor(b.Owner)+1e-9 {
				return false // the week's hours are used up
			}
		}
		if until.Sub(b.Until) < time.Minute {
			return false
		}
		s.net.Bookings[i].Until = until
		return true
	}
	return false
}
