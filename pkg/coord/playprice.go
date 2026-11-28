package coord

import (
	"math"
	"strings"
	"time"

	"github.com/I232826/ratlines/pkg/roles"
)

// Paid play (a machine's owner sets a price per hour on it): guests pay
// from prepaid credit with that machine, for the time they actually had
// it. A booking, a turn or an extension never goes past what their credit
// covers, nor past the hours the owner lends it. The owner's own class
// (index 0) is never charged or limited.

// monthRange is the calendar month (UTC) t falls in.
func monthRange(t time.Time) (time.Time, time.Time) {
	t = t.UTC()
	a := time.Date(t.Year(), t.Month(), 1, 0, 0, 0, 0, time.UTC)
	return a, a.AddDate(0, 1, 0)
}

// hoursUsed is how long owner has had resource within [a, b) up to now.
func (s *Server) hoursUsed(resource, owner string, a, b, now time.Time) float64 {
	var h float64
	for _, bk := range s.net.Bookings {
		if bk.Resource != resource || bk.Owner != owner {
			continue
		}
		end := bk.Until
		if bk.Ended != nil && bk.Ended.Before(end) {
			end = *bk.Ended
		}
		if now.Before(end) {
			end = now
		}
		from := bk.From
		if from.Before(a) {
			from = a
		}
		if end.After(b) {
			end = b
		}
		if end.After(from) {
			h += end.Sub(from).Hours()
		}
	}
	return h
}

// hoursAhead is the not yet used part of owner's bookings of resource.
func (s *Server) hoursAhead(resource, owner string, now time.Time) float64 {
	var h float64
	for _, bk := range s.net.Bookings {
		if bk.Resource != resource || bk.Owner != owner || bk.Ended != nil || !bk.Until.After(now) {
			continue
		}
		from := bk.From
		if from.Before(now) {
			from = now
		}
		h += bk.Until.Sub(from).Hours()
	}
	return h
}

func centsOf(v float64) int64 { return int64(math.Ceil(v*100 - 1e-6)) }

// playCharged is what owner was charged for resource this month (not
// refused).
func (s *Server) playCharged(host, resource, owner, month string) int64 {
	var c int64
	for _, e := range s.net.Credits {
		if e.Kind == "charge" && e.Host == host && e.Guest == owner && e.Month == month && e.State != "refused" && e.Note == "play:"+resource {
			c += e.Cents
		}
	}
	return c
}

// creditLeft is what owner can still spend on host: their balance, less
// charges waiting, time used but not charged yet, and time booked ahead.
func (s *Server) creditLeft(r roles.Resource, owner string, now time.Time) int64 {
	var left int64
	for _, b := range Balances(s.net.Credits) {
		if b.Host == r.Device && b.Guest == owner {
			left = b.Cents - b.Pending
		}
	}
	a, b := monthRange(now)
	month := a.Format("2006-01")
	used := centsOf(s.hoursUsed(r.Name, owner, a, b, now) * r.PricePerHour)
	if unbilled := used - s.playCharged(r.Device, r.Name, owner, month); unbilled > 0 {
		left -= unbilled
	}
	return left - centsOf(s.hoursAhead(r.Name, owner, now)*r.PricePerHour)
}

// guestUntil is how far a guest of class index ci may have r from `from`,
// wanting until `want`: cut at the end of the owner's lending hours and
// at what their credit pays for. why says which one cut it.
func (s *Server) guestUntil(r roles.Resource, owner string, ci int, from, want, now time.Time) (until time.Time, why string) {
	if ci <= 0 {
		return want, ""
	}
	until = want
	if open := r.OpenUntil(from); open.Before(until) {
		until, why = open, "hours"
	}
	if r.PricePerHour > 0 {
		left := s.creditLeft(r, owner, now)
		// Time from `from` that is already booked counts in creditLeft;
		// what's asked here is beyond it.
		h := float64(max(left, 0)) / 100 / r.PricePerHour
		if c := from.Add(time.Duration(h * float64(time.Hour))); c.Before(until) {
			until, why = c, "credit"
		}
	}
	if until.Before(from) {
		until = from
	}
	return until, why
}

// guestRefusal is why a guest can't have r from..until, or "".
func (s *Server) guestRefusal(r roles.Resource, owner string, ci int, from, until, now time.Time) string {
	got, why := s.guestUntil(r, owner, ci, from, until, now)
	if !got.Before(until) {
		return ""
	}
	if why == "hours" {
		return "that's outside the hours its owner lends it"
	}
	return "your credit with " + r.Device + " doesn't cover that: top up with its owner first"
}

// chargePlay charges guests for the time they had host's priced machines
// this month. Callers hold s.mu.
func (s *Server) chargePlay(host, hostOwner string, now time.Time) []Credit {
	var made []Credit
	a, b := monthRange(now)
	month := a.Format("2006-01")
	for _, r := range s.net.Policy.Resources {
		if r.Device != host || r.PricePerHour <= 0 {
			continue
		}
		owners := map[string]bool{}
		for _, bk := range s.net.Bookings {
			if bk.Resource == r.Name && bk.Owner != hostOwner && (strings.HasPrefix(bk.Owner, "login:") || strings.HasPrefix(bk.Owner, "user:")) {
				owners[bk.Owner] = true
			}
		}
		for o := range owners {
			if classIndex(r, s.classOfOwner(r, o)) == 0 {
				continue
			}
			due := centsOf(s.hoursUsed(r.Name, o, a, b, now)*r.PricePerHour) - s.playCharged(host, r.Name, o, month)
			if due < 1 {
				continue
			}
			cur := r.Currency
			if cur == "" {
				cur = "EUR"
			}
			c := Credit{ID: newID(), Host: host, HostOwner: hostOwner, Guest: o, Kind: "charge", Cents: due,
				Currency: cur, Month: month, Note: "play:" + r.Name, At: now.UTC(), State: "pending"}
			s.net.Credits = append(s.net.Credits, c)
			made = append(made, c)
		}
	}
	return made
}

// classOfOwner is the class an owner's bookings of r were made in.
func (s *Server) classOfOwner(r roles.Resource, owner string) string {
	for _, bk := range s.net.Bookings {
		if bk.Resource == r.Name && bk.Owner == owner {
			return bk.Class
		}
	}
	return ""
}
