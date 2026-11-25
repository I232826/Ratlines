package roles

import (
	"fmt"
	"slices"
	"strings"
	"time"
)

// Offers and grants (SHARING.md, building block 2): the owner of a
// machine offers something it reaches (a Netshare with OfferedBy set) and
// grants it to specific people, roles or devices, with a quota and an
// expiry. Offers and grants are made on the machine itself and announced;
// the machine's gateway enforces only its own copy, so nobody else — not
// an admin, not the coordinator — can widen what it gives away.

// OnionSharePrefix names grants for this machine's hidden services
// ("onion:<name>"): who may get anonymous tokens for them.
const OnionSharePrefix = "onion:"

// Grant lets To use an offered share.
type Grant struct {
	ID    string `json:"id"`
	Share string `json:"share"`
	// To: owner IDs ("user:…", "login:…"), "device:<name>", role names,
	// or Wildcard.
	To []string `json:"to"`
	// QuotaMB per Period ("day" or "month", default month); 0: no quota.
	// Counted per grantee, over everything they move through this machine.
	QuotaMB int64  `json:"quota_mb,omitempty"`
	Period  string `json:"period,omitempty"`
	// Expires: zero never.
	Expires time.Time `json:"expires,omitempty"`
	Note    string    `json:"note,omitempty"`
	// IssuedBy is the machine (set when announced).
	IssuedBy string `json:"issued_by,omitempty"`
	// Exhausted lists grantees over quota this period (set by the machine).
	Exhausted []string `json:"exhausted,omitempty"`
}

// Covers reports whether the grant is for member m.
func (g Grant) Covers(m Member) bool {
	key := MemberKey(m)
	for _, t := range g.To {
		if t == Wildcard || t == key || t == "device:"+m.Name || slices.Contains(m.Roles, t) || (m.Network != "" && t == "network:"+m.Network) {
			return true
		}
	}
	return false
}

// Valid reports whether the grant lets m in at t: not expired, not over
// quota.
func (g Grant) Valid(m Member, t time.Time) bool {
	if !g.Expires.IsZero() && !t.Before(g.Expires) {
		return false
	}
	return g.Covers(m) && !slices.Contains(g.Exhausted, MemberKey(m))
}

// PeriodKey is the quota period t falls in.
func (g Grant) PeriodKey(t time.Time) string {
	if g.Period == "day" {
		return t.UTC().Format("2006-01-02")
	}
	return t.UTC().Format("2006-01")
}

// Granted reports whether a grant lets m use share s now.
func (p Policy) Granted(s Netshare, m Member, now time.Time) bool {
	for _, g := range p.Grants {
		// Only the machine that forwards the share can grant it.
		if g.Share == s.Name && g.IssuedBy == s.Via && s.OfferedBy == s.Via && g.Valid(m, now) {
			return true
		}
	}
	return false
}

// ComputeShare is what grants for running jobs on a machine name as their
// share (COMPUTE.md).
const ComputeShare = "@compute"

// StorageShare is what grants for keeping cloud pieces on a machine name
// as their share: the machine is then a storage node for the grantees.
const StorageShare = "@storage"

// ContainersShare is what grants for keeping containers on a machine name
// as their share (small servers of the grantees', reached with rali ssh).
const ContainersShare = "@containers"

// WayShare is what a way-out device grants the machine running a
// container that goes out through it: only a tunnel between the two, no
// use of the way out by the machine itself.
const WayShare = "@way"

// ValidateOffers checks what one machine offers: its shares go through
// itself, and its grants are for its own shares.
func ValidateOffers(device string, shares []Netshare, grants []Grant) error {
	own := map[string]bool{}
	for _, s := range shares {
		if s.Via != device {
			return fmt.Errorf("roles: offer %q: a machine offers only what it forwards itself", s.Name)
		}
		own[s.Name] = true
	}
	ids := map[string]bool{}
	for _, g := range grants {
		if g.ID == "" || ids[g.ID] {
			return fmt.Errorf("roles: grant needs a unique id")
		}
		ids[g.ID] = true
		if !own[g.Share] && g.Share != ComputeShare && g.Share != StorageShare && g.Share != ContainersShare && g.Share != WayShare && !strings.HasPrefix(g.Share, OnionSharePrefix) {
			return fmt.Errorf("roles: grant %s: %q isn't offered by %s", g.ID, g.Share, device)
		}
		if len(g.To) == 0 {
			return fmt.Errorf("roles: grant %s: for whom?", g.ID)
		}
		if g.Period != "" && g.Period != "day" && g.Period != "month" {
			return fmt.Errorf("roles: grant %s: period is day or month", g.ID)
		}
		if g.QuotaMB < 0 {
			return fmt.Errorf("roles: grant %s: negative quota", g.ID)
		}
	}
	return nil
}
