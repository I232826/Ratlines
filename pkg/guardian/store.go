package guardian

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"sort"
	"time"

	"ratlines/pkg/secretfile"
)

// Held is a share this device keeps for another owner.
type Held struct {
	Share
	From     string    `json:"from"` // the owner's device that handed it over
	Received time.Time `json:"received"`
}

// Store keeps held shares in the state directory (guardian/<hash of the
// owner ID>), sealed like keys.
type Store struct{ Dir string }

func (st Store) path(owner string) (string, error) {
	if owner == "" || len(owner) > 256 {
		return "", errors.New("guardian: strange owner ID")
	}
	h := sha256.Sum256([]byte(owner))
	return filepath.Join(st.Dir, "guardian", hex.EncodeToString(h[:16])), nil
}

// Put keeps (or replaces) the share for its owner.
func (st Store) Put(h Held) error {
	p, err := st.path(h.Owner)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		return err
	}
	raw, _ := json.Marshal(h)
	return secretfile.Write(p, raw, 0o600)
}

// Get is the share held for owner.
func (st Store) Get(owner string) (Held, error) {
	var h Held
	p, err := st.path(owner)
	if err != nil {
		return h, err
	}
	raw, err := secretfile.Read(p)
	if err != nil {
		return h, err
	}
	return h, json.Unmarshal(raw, &h)
}

// List is every held share (without the secret part).
func (st Store) List() []Held {
	ents, _ := os.ReadDir(filepath.Join(st.Dir, "guardian"))
	out := []Held{}
	for _, e := range ents {
		var h Held
		raw, err := secretfile.Read(filepath.Join(st.Dir, "guardian", e.Name()))
		if err != nil || json.Unmarshal(raw, &h) != nil {
			continue
		}
		h.Y = nil
		out = append(out, h)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].OwnerCert.OwnerName < out[j].OwnerCert.OwnerName })
	return out
}

// Drop forgets the share held for owner.
func (st Store) Drop(owner string) error {
	p, err := st.path(owner)
	if err != nil {
		return err
	}
	err = os.Remove(p)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	return err
}
