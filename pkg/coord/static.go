package coord

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
)

// StaticSource reads network state from a JSON file on disk. It re-reads
// the file on every Fetch so edits are picked up without a restart,
// which makes it useful for testing and for small static deployments.
type StaticSource struct {
	path string
}

// NewStaticSource returns a Source backed by the JSON file at path.
func NewStaticSource(path string) *StaticSource {
	return &StaticSource{path: path}
}

// Fetch reads and validates the network state file.
func (s *StaticSource) Fetch(_ context.Context) (Network, error) {
	raw, err := os.ReadFile(s.path)
	if err != nil {
		return Network{}, fmt.Errorf("coord: read state file: %w", err)
	}
	var n Network
	if err := json.Unmarshal(raw, &n); err != nil {
		return Network{}, fmt.Errorf("coord: parse state file %s: %w", s.path, err)
	}
	if err := n.Validate(); err != nil {
		return Network{}, err
	}
	return n, nil
}

