package coord

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"sync"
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

// MemorySource serves an in-memory Network. Useful for tests and as the
// backing store for the central coordinator.
type MemorySource struct {
	mu sync.RWMutex
	n  Network
}

// NewMemorySource returns a Source serving the given network state.
func NewMemorySource(n Network) *MemorySource {
	return &MemorySource{n: n}
}

// Fetch returns the current in-memory state.
func (m *MemorySource) Fetch(_ context.Context) (Network, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.n, nil
}

// Set replaces the in-memory state.
func (m *MemorySource) Set(n Network) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.n = n
}
