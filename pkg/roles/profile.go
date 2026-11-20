package roles

import "fmt"

// Profile is what kind of network this is (SHARING.md 8): which of the
// protections meant for strangers are on. "friends" — a private network of
// a few people — has none of them; "community" has all. Each can be set on
// its own on top of the preset. Certificates-only identity isn't here: it
// is always on.
type Profile struct {
	Preset string `json:"preset,omitempty"` // "friends" (default) or "community"

	// Verification: verifiers vouch that owner keys are real, known
	// people (9a); required for shared purchases and hosting others'
	// hardware.
	Verification *bool `json:"verification,omitempty"`
	// Onion routing for services that don't need low latency (8b).
	Onion *bool `json:"onion,omitempty"`
	// Attestation: a node's real address counts only when servers of
	// three verified people confirm it (8b; needs verification).
	Attestation *bool `json:"attestation,omitempty"`
	// Credits: prepaid credits, with price ceilings, pay for others'
	// resources (8).
	Credits *bool `json:"credits,omitempty"`
	// CommunityAlerts: a lost device's owner may alert others in the
	// network (9b). Off, alerts reach only the owner's own devices.
	CommunityAlerts *bool `json:"community_alerts,omitempty"`
	// AttestersPerPerson is how many of a person's servers may confirm
	// addresses (8b): 2, or 1 in a tighter network.
	AttestersPerPerson int `json:"attesters_per_person,omitempty"`
	// MaxKWhPrice is the price ceiling for energy in credits (in the
	// hosts' currency): charges value a kWh at most this. 0: none.
	MaxKWhPrice float64 `json:"max_kwh_price,omitempty"`
}

// Features are a profile's settings in force.
type Features struct {
	Preset             string  `json:"preset"`
	Verification       bool    `json:"verification"`
	Onion              bool    `json:"onion"`
	Attestation        bool    `json:"attestation"`
	Credits            bool    `json:"credits"`
	CommunityAlerts    bool    `json:"community_alerts"`
	AttestersPerPerson int     `json:"attesters_per_person"`
	MaxKWhPrice        float64 `json:"max_kwh_price,omitempty"`
}

// Presets are the profiles' starting points.
var Presets = map[string]Features{
	"friends":   {Preset: "friends", AttestersPerPerson: 2},
	"community": {Preset: "community", Verification: true, Onion: true, Attestation: true, Credits: true, CommunityAlerts: true, AttestersPerPerson: 2},
}

// Features resolves the preset and the settings made on top of it.
func (p Profile) Features() Features {
	f, ok := Presets[p.Preset]
	if !ok {
		f = Presets["friends"]
	}
	set := func(dst *bool, v *bool) {
		if v != nil {
			*dst = *v
		}
	}
	set(&f.Verification, p.Verification)
	set(&f.Onion, p.Onion)
	set(&f.Attestation, p.Attestation)
	set(&f.Credits, p.Credits)
	set(&f.CommunityAlerts, p.CommunityAlerts)
	if p.AttestersPerPerson > 0 {
		f.AttestersPerPerson = p.AttestersPerPerson
	}
	f.MaxKWhPrice = p.MaxKWhPrice
	return f
}

// Validate checks the profile.
func (p Profile) Validate() error {
	if _, ok := Presets[p.Preset]; p.Preset != "" && !ok {
		return fmt.Errorf("roles: unknown profile preset %q (friends or community)", p.Preset)
	}
	if p.MaxKWhPrice < 0 {
		return fmt.Errorf("roles: the price ceiling can't be negative")
	}
	if p.AttestersPerPerson < 0 || p.AttestersPerPerson > 2 {
		return fmt.Errorf("roles: attesters_per_person is 1 or 2")
	}
	if f := p.Features(); f.Attestation && !f.Verification {
		return fmt.Errorf("roles: address attestation counts verified people, so it needs verification on")
	}
	return nil
}
