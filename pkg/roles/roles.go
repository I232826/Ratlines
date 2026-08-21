// Package roles implements the Discord-style role/capability model: named
// role bundles of network reachability rules, capability flags (e.g.
// storage_node), and channel permissions, additive across a device's
// assigned roles. See ARCHITECTURE.md section 4.
package roles

import (
	"fmt"
	"sort"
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
}

// Policy is the full set of roles defined for a network.
type Policy struct {
	Roles []Role `json:"roles"`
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
	seen := make(map[string]bool, len(p.Roles))
	for _, r := range p.Roles {
		if r.Name == "" {
			return fmt.Errorf("roles: role with empty name")
		}
		if seen[r.Name] {
			return fmt.Errorf("roles: duplicate role %q", r.Name)
		}
		seen[r.Name] = true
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
	}
	return g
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
		},
		{
			Name:         "server",
			Rules:        []Rule{{To: []string{"server", "desktop", "mobile"}}},
			Capabilities: []Capability{CapStorageNode, CapChatPost},
			Channels:     []string{Wildcard},
		},
		{
			Name:         "desktop",
			Rules:        []Rule{{To: []string{"server", "desktop", "mobile"}}},
			Capabilities: []Capability{CapStorageNode, CapChatPost},
			Channels:     []string{Wildcard},
		},
		{
			Name:         "mobile",
			Rules:        []Rule{{To: []string{"server", "desktop", "mobile"}}},
			Capabilities: []Capability{CapChatPost},
			Channels:     []string{Wildcard},
		},
		{
			Name:  "guest",
			Rules: []Rule{{To: []string{"server"}}},
		},
	}}
}
