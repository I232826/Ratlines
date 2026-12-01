package playsession

import "testing"

func TestSteamStatus(t *testing.T) {
	for line, want := range map[string]Status{
		"[2026-12-01 18:44:07] Downloading update (258,902 of 483,489 KB)...": {What: "Steam is downloading its update", Frac: 258902.0 / 483489},
		"[2026-12-01 18:44:20] Extracting package...":                         {What: "Steam is installing its update", Frac: -1},
		"[2026-12-01 18:38:53] Error: Steam needs to be online to update.":    {What: "Steam needs to be online to update.", Frac: -1, Error: true},
	} {
		got, ok := steamStatus(line)
		if !ok || got != want {
			t.Errorf("%q: %+v %v", line, got, ok)
		}
	}
	if _, ok := steamStatus("[2026-12-01 18:44:07] Saving metrics to disk"); ok {
		t.Error("an uninteresting line showed")
	}
}
