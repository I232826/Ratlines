package agent

import (
	"testing"
)

// Each device hides that it's on, or shows it, or goes like the rest.
func TestQuietPerDevice(t *testing.T) {
	s := &Settings{Dir: t.TempDir()}
	must := func(raw string) {
		t.Helper()
		if err := s.Update([]byte(raw)); err != nil {
			t.Fatal(err)
		}
	}
	must(`{"quiet": true, "quiet_devices": {"pixel": "show", "splinter": "hide"}}`)
	o := s.Get()
	if !o.QuietFor("vox") || o.QuietFor("pixel") || !o.QuietFor("splinter") {
		t.Fatal(o)
	}
	must(`{"quiet": false, "quiet_devices": {"pixel": ""}}`) // like the rest again
	o = s.Get()
	if o.QuietFor("vox") || o.QuietFor("pixel") || !o.QuietFor("splinter") || len(o.QuietDevices) != 1 {
		t.Fatal(o)
	}
	if s.Update([]byte(`{"quiet_devices": {"vox": "maybe"}}`)) == nil {
		t.Fatal("not a choice")
	}
}
