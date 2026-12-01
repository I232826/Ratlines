package agent

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/I232826/Ratlines/pkg/roles"
)

// A play session's way out from before a restart is nobody's: it goes; a
// job's stays.
func TestStalePlayExitsGo(t *testing.T) {
	dir := t.TempDir()
	st := map[string]any{"job_exits": []roles.Handout{
		{Name: "play-vox-play", Address: "10.44.240.2"},
		{Name: "job-abc", Address: "10.44.240.3"},
	}}
	raw, _ := json.Marshal(st)
	os.WriteFile(filepath.Join(dir, "offers.json"), raw, 0o600)
	o := OpenOffers(nil, dir)
	if len(o.state.JobExits) != 1 || o.state.JobExits[0].Name != "job-abc" {
		t.Fatalf("job exits: %+v", o.state.JobExits)
	}
	raw, _ = os.ReadFile(filepath.Join(dir, "offers.json"))
	var back struct {
		JobExits []roles.Handout `json:"job_exits"`
	}
	json.Unmarshal(raw, &back)
	if len(back.JobExits) != 1 {
		t.Fatal("the stale way out stayed on disk")
	}
}
