// Package roles implements the Discord-style role/capability model: named
// role bundles of network reachability rules, capability flags (e.g.
// storage_node), and channel permissions, additive across a device's
// assigned roles. See ARCHITECTURE.md section 4.
package roles

import (
	"encoding/json"
	"fmt"
	"sort"
	"time"
)

// Capability is a non-network permission granted by a role.
type Capability string

const (
	// CapStorageNode allows a device to hold erasure-coded file shards.
	CapStorageNode Capability = "storage_node"
	// CapRevoke allows a device to publish revocation tombstones.
	CapRevoke Capability = "revoke"
	// CapAdmin allows managing roles and device assignments.
	CapAdmin Capability = "admin"
	// CapChatPost allows posting messages in chat rooms.
	CapChatPost Capability = "chat_post"
	// CapChatManage allows deleting messages and managing rooms.
	CapChatManage Capability = "chat_manage"
	// CapAttest lets a server confirm the addresses it sees peers at
	// (address attestation, SHARING.md 8b); it counts only for verified
	// owners.
	CapAttest Capability = "attest"
)

// Wildcard matches any role in a Rule's To field.
const Wildcard = "*"

// Rule grants devices holding this role the ability to reach devices
// holding any of the named roles. A Rule with To == []string{Wildcard}
// reaches everything.
type Rule struct {
	To []string `json:"to"`
}

// Role is a named bundle of reachability rules and capabilities.
// A device's effective permissions are the union of all roles it holds.
type Role struct {
	Name         string       `json:"name"`
	Rules        []Rule       `json:"rules,omitempty"`
	Capabilities []Capability `json:"capabilities,omitempty"`
	// Channels this role may read/post in. Wildcard grants all.
	Channels []string `json:"channels,omitempty"`

	// HeartbeatGrace is the dead-man's switch: how long a device holding
	// this role may go without checking in before TimeoutAction is taken.
	// Zero disables it for this role.
	HeartbeatGrace Duration `json:"heartbeat_grace,omitempty"`
	// TimeoutAction is what happens when the grace period runs out:
	// ActionQuarantine (default; an admin can restore the device) or
	// ActionHardRevoke (permanent; the device must re-enroll).
	TimeoutAction TimeoutAction `json:"timeout_action,omitempty"`

	// Autopanic is what a device with this role does on its own when it
	// looks lost or seized (see autopanic.go). Nil: nothing.
	Autopanic *Autopanic `json:"autopanic,omitempty"`
}

// TimeoutAction is the dead-man's switch response.
type TimeoutAction string

const (
	ActionQuarantine TimeoutAction = "quarantine"
	ActionHardRevoke TimeoutAction = "hard_revoke"
)

// MinHeartbeatGrace guards against a typo like "30" (seconds? minutes?)
// quarantining a whole network.
const MinHeartbeatGrace = 10 * time.Second

// Duration is a time.Duration written as a string in JSON ("15m", "7d"
// is not valid Go syntax, so days are written as hours: "168h").
type Duration time.Duration

func (d Duration) MarshalJSON() ([]byte, error) {
	return json.Marshal(time.Duration(d).String())
}

func (d *Duration) UnmarshalJSON(b []byte) error {
	var s string
	if err := json.Unmarshal(b, &s); err != nil {
		return fmt.Errorf("duration must be a string like \"15m\" or \"168h\"")
	}
	v, err := time.ParseDuration(s)
	if err != nil {
		return err
	}
	*d = Duration(v)
	return nil
}

// Policy is the full set of roles defined for a network.
type Policy struct {
	Roles []Role `json:"roles"`
	// Netshares are things devices share through the mesh (see
	// netshare.go). Like the roles, they're local policy, never gossiped.
	Netshares []Netshare `json:"netshares,omitempty"`
	// Handouts are plain WireGuard configs given to non-Ratlines devices,
	// each for one share.
	Handouts []Handout `json:"handouts,omitempty"`
	// Resources are exclusive hardware (resource.go), booked by owners.
	Resources []Resource `json:"resources,omitempty"`
	// Holds are who holds each resource now. The coordinator computes
	// them; they are never edited by hand.
	Holds []Hold `json:"holds,omitempty"`
	// Grants are machines' own grants for the shares they offer
	// (grant.go), as they announced them.
	Grants []Grant `json:"grants,omitempty"`
	// Profile is what kind of network this is: which protections for
	// strangers are on (profile.go).
	Profile Profile `json:"profile,omitzero"`
	// Verifiers are the people or groups this network trusts to verify
	// identities in real life (SHARING.md 9a), by owner ID.
	Verifiers []Verifier `json:"verifiers,omitempty"`
}

// Verifier is someone the network trusts to verify people.
type Verifier struct {
	Owner string `json:"owner"`
	Name  string `json:"name,omitempty"`
}

// Lookup returns the named role, or false if it isn't defined.
func (p Policy) Lookup(name string) (Role, bool) {
	for _, r := range p.Roles {
		if r.Name == name {
			return r, true
		}
	}
	return Role{}, false
}

// Validate reports whether the policy is internally consistent: role
// names must be unique and non-empty, and every role referenced by a
// rule must exist.
func (p Policy) Validate() error {
	if err := p.Profile.Validate(); err != nil {
		return err
	}
	seen := make(map[string]bool, len(p.Roles))
	for _, r := range p.Roles {
		if r.Name == "" {
			return fmt.Errorf("roles: role with empty name")
		}
		if seen[r.Name] {
			return fmt.Errorf("roles: duplicate role %q", r.Name)
		}
		seen[r.Name] = true
		if g := time.Duration(r.HeartbeatGrace); g != 0 && g < MinHeartbeatGrace {
			return fmt.Errorf("roles: role %q: heartbeat_grace %s is below the minimum %s", r.Name, g, MinHeartbeatGrace)
		}
		switch r.TimeoutAction {
		case "", ActionQuarantine, ActionHardRevoke:
		default:
			return fmt.Errorf("roles: role %q: timeout_action must be %q or %q", r.Name, ActionQuarantine, ActionHardRevoke)
		}
		if err := r.Autopanic.validate(r.Name); err != nil {
			return err
		}
	}
	if err := p.validateNetshares(); err != nil {
		return err
	}
	if err := p.validateResources(); err != nil {
		return err
	}
	if err := p.validateHandouts(); err != nil {
		return err
	}
	for _, r := range p.Roles {
		for _, rule := range r.Rules {
			for _, to := range rule.To {
				if to == Wildcard {
					continue
				}
				if !seen[to] {
					return fmt.Errorf("roles: role %q has rule referencing undefined role %q", r.Name, to)
				}
			}
		}
	}
	return nil
}

// Grants is the resolved, additive permission set for a device, derived
// from all the roles it holds.
type Grants struct {
	// reachable role names; the wildcard entry means "all roles".
	reachable map[string]bool
	caps      map[Capability]bool
	channels  map[string]bool

	grace  time.Duration // 0 = no dead-man's switch
	action TimeoutAction
}

// Resolve computes the union of permissions granted by roleNames.
// Unknown role names are ignored rather than failing, so a device
// holding a role that was deleted mid-flight degrades to fewer
// permissions instead of erroring into an undefined state.
func (p Policy) Resolve(roleNames []string) Grants {
	g := Grants{
		reachable: make(map[string]bool),
		caps:      make(map[Capability]bool),
		channels:  make(map[string]bool),
	}
	for _, name := range roleNames {
		role, ok := p.Lookup(name)
		if !ok {
			continue
		}
		for _, rule := range role.Rules {
			for _, to := range rule.To {
				g.reachable[to] = true
			}
		}
		for _, c := range role.Capabilities {
			g.caps[c] = true
		}
		for _, ch := range role.Channels {
			g.channels[ch] = true
		}
		// Dead-man's switch: the strictest role wins — the shortest
		// grace, and hard revoke over quarantine.
		if rg := time.Duration(role.HeartbeatGrace); rg > 0 {
			if g.grace == 0 || rg < g.grace {
				g.grace = rg
			}
			if role.TimeoutAction == ActionHardRevoke {
				g.action = ActionHardRevoke
			}
		}
	}
	if g.grace > 0 && g.action == "" {
		g.action = ActionQuarantine
	}
	return g
}

// DeadMansSwitch returns how long the device may stay silent and what
// happens after. A zero grace means the switch is off.
func (g Grants) DeadMansSwitch() (time.Duration, TimeoutAction) {
	return g.grace, g.action
}

// CanReachRole reports whether these grants allow reaching a device that
// holds the named role.
func (g Grants) CanReachRole(role string) bool {
	return g.reachable[Wildcard] || g.reachable[role]
}

// CanReachDevice reports whether these grants allow reaching a device
// holding any of the given roles.
func (g Grants) CanReachDevice(deviceRoles []string) bool {
	if g.reachable[Wildcard] {
		return true
	}
	for _, r := range deviceRoles {
		if g.reachable[r] {
			return true
		}
	}
	return false
}

// Has reports whether these grants include a capability.
func (g Grants) Has(c Capability) bool {
	return g.caps[c]
}

// CanAccessChannel reports whether these grants allow a channel.
func (g Grants) CanAccessChannel(name string) bool {
	return g.channels[Wildcard] || g.channels[name]
}

// ReachableRoles returns the sorted role names these grants can reach.
// The wildcard is returned as-is if present.
func (g Grants) ReachableRoles() []string {
	out := make([]string, 0, len(g.reachable))
	for r := range g.reachable {
		out = append(out, r)
	}
	sort.Strings(out)
	return out
}

// DefaultPolicy returns the built-in roles described in ARCHITECTURE.md
// section 4. Networks can extend or replace these with custom roles.
func DefaultPolicy() Policy {
	return Policy{Roles: []Role{
		{
			Name:         "owner",
			Rules:        []Rule{{To: []string{Wildcard}}},
			Capabilities: []Capability{CapStorageNode, CapRevoke, CapAdmin, CapChatPost, CapChatManage},
			Channels:     []string{Wildcard},
			// Owners are trusted devices: long grace, restorable.
			HeartbeatGrace: Duration(7 * 24 * time.Hour),
			TimeoutAction:  ActionQuarantine,
		},
		{
			Name:         "server",
			Rules:        []Rule{{To: []string{"server", "desktop", "mobile"}}},
			Capabilities: []Capability{CapStorageNode, CapChatPost},
			Channels:     []string{Wildcard},
			// Always-on: going quiet is suspicious, so a short grace.
			HeartbeatGrace: Duration(15 * time.Minute),
			TimeoutAction:  ActionQuarantine,
		},
		{
			Name:           "desktop",
			Rules:          []Rule{{To: []string{"server", "desktop", "mobile"}}},
			Capabilities:   []Capability{CapStorageNode, CapChatPost},
			Channels:       []string{Wildcard},
			HeartbeatGrace: Duration(72 * time.Hour),
			TimeoutAction:  ActionQuarantine,
		},
		{
			Name:         "mobile",
			Rules:        []Rule{{To: []string{"server", "desktop", "mobile"}}},
			Capabilities: []Capability{CapChatPost},
			Channels:     []string{Wildcard},
			// Phones lose signal legitimately: long grace, restorable.
			HeartbeatGrace: Duration(7 * 24 * time.Hour),
			TimeoutAction:  ActionQuarantine,
		},
		{
			Name:  "guest",
			Rules: []Rule{{To: []string{"server"}}},
			// Guest access is temporary: once gone for a day, it's over.
			HeartbeatGrace: Duration(24 * time.Hour),
			TimeoutAction:  ActionHardRevoke,
		},
	}}
}
