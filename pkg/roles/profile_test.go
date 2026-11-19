package roles

import "testing"

func TestProfiles(t *testing.T) {
	if f := (Profile{}).Features(); f.Preset != "friends" || f.Verification || f.Onion || f.Credits || f.CommunityAlerts || f.Attestation {
		t.Fatalf("default: %+v", f)
	}
	if f := (Profile{Preset: "community"}).Features(); !f.Verification || !f.Onion || !f.Attestation || !f.Credits || !f.CommunityAlerts {
		t.Fatalf("community: %+v", f)
	}
	off, on := false, true
	f := Profile{Preset: "community", Onion: &off, AttestersPerPerson: 1}.Features()
	if f.Onion || !f.Credits || f.AttestersPerPerson != 1 {
		t.Fatalf("community without onion: %+v", f)
	}
	if f := (Profile{Credits: &on}).Features(); !f.Credits || f.Verification {
		t.Fatalf("friends with credits: %+v", f)
	}
	if (Profile{Preset: "nope"}).Validate() == nil {
		t.Fatal("unknown preset accepted")
	}
	if (Profile{Attestation: &on}).Validate() == nil {
		t.Fatal("attestation without verification accepted")
	}
	if (Profile{Preset: "community"}).Validate() != nil {
		t.Fatal("community refused")
	}
}
