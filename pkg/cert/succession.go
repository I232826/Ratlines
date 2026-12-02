package cert

import (
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"sort"
	"sync"
	"time"
)

// Owner key succession: when a device carrying an owner's identity is
// lost, the owner key it holds must stop counting, without re-signing
// everything it signed. A Succession retires the old key: the owner's new
// key, certified by the same issuer for the same owner, and the list of
// what the old key signed that still counts (the owner's other devices,
// by their WireGuard keys, and the owners they invited, by their keys).
// Anything else the old key signed, before or after, no longer verifies:
// a thief holding it can't add devices or invite anyone. The first
// succession of a key wins.

// Succession retires Old in favour of New.Key. Keep names what Old
// signed that still counts: "device:<WireGuard key>" for the owner's
// devices, "owner:<owner ID>" for the people they invited.
type Succession struct {
	Old  string    `json:"old"`
	New  OwnerCert `json:"new"`
	Keep []string  `json:"keep"`
	At   int64     `json:"at"`
	// Both keys sign: the old one (only its holder retires it) and the new.
	OldSig string `json:"old_sig"`
	NewSig string `json:"new_sig"`
}

func (s Succession) payload() []byte {
	c := s
	c.OldSig, c.NewSig = "", ""
	b, _ := json.Marshal(c)
	return append([]byte("ratlines-owner-succession\x00"), b...)
}

// NewSuccession retires old in favour of newKey (certified by newCert).
func NewSuccession(old, newKey *SigningIdentity, newCert OwnerCert, keep []string) (Succession, error) {
	if newCert.Key != newKey.PublicKeyHex() || newCert.Succeeds == nil || newCert.Succeeds.Key != old.PublicKeyHex() {
		return Succession{}, errors.New("cert: the new certificate doesn't succeed the old key")
	}
	s := Succession{Old: old.PublicKeyHex(), New: newCert, Keep: keep, At: time.Now().UTC().Unix()}
	p := s.payload()
	s.OldSig = hex.EncodeToString(ed25519.Sign(old.Private, p))
	s.NewSig = hex.EncodeToString(ed25519.Sign(newKey.Private, p))
	return s, nil
}

// Verify checks both signatures and the new key's certificate.
func (s Succession) Verify(ta TrustAnchors) error {
	if s.New.Succeeds == nil || s.New.Succeeds.Key != s.Old {
		return errors.New("cert: succession: the new certificate doesn't name the old key")
	}
	p := s.payload()
	for _, ks := range [][2]string{{s.Old, s.OldSig}, {s.New.Key, s.NewSig}} {
		k, err := ParsePublicKey(ks[0])
		if err != nil {
			return err
		}
		sig, err := hex.DecodeString(ks[1])
		if err != nil || !ed25519.Verify(k, p, sig) {
			return errors.New("cert: succession: signature invalid")
		}
	}
	return s.New.Verify(ta)
}

// --- what's retired (one registry per process: its network's)

var retired = struct {
	sync.RWMutex
	keep map[string]map[string]bool // old key → what still counts
	by   map[string]Succession
}{keep: map[string]map[string]bool{}, by: map[string]Succession{}}

// Retire records a verified succession; the first of a key wins (it
// reports whether this one is it).
func Retire(s Succession) bool {
	retired.Lock()
	defer retired.Unlock()
	if prev, ok := retired.by[s.Old]; ok {
		return prev.NewSig == s.NewSig
	}
	k := map[string]bool{}
	for _, e := range s.Keep {
		k[e] = true
	}
	retired.keep[s.Old], retired.by[s.Old] = k, s
	return true
}

// Successions are the recorded ones.
func Successions() []Succession {
	retired.RLock()
	defer retired.RUnlock()
	out := make([]Succession, 0, len(retired.by))
	for _, s := range retired.by {
		out = append(out, s)
	}
	return out
}

// Retired reports whether key is retired.
func Retired(key string) bool {
	retired.RLock()
	defer retired.RUnlock()
	_, ok := retired.keep[key]
	return ok
}

// successorOf is the key that replaced key ("": none).
func successorOf(key string) string {
	retired.RLock()
	defer retired.RUnlock()
	return retired.by[key].New.Key
}

// stillCounts: what key signed (entry) counts, unless key is retired and
// entry isn't kept.
func stillCounts(key, entry string) error {
	retired.RLock()
	defer retired.RUnlock()
	k, ok := retired.keep[key]
	if ok && !k[entry] {
		return fmt.Errorf("cert: signed with a retired owner key (%s…)", key[:min(12, len(key))])
	}
	return nil
}

// ResetRetired forgets every succession (tests).
func ResetRetired() {
	retired.Lock()
	retired.keep, retired.by = map[string]map[string]bool{}, map[string]Succession{}
	retired.Unlock()
}

var successionFile struct {
	sync.Mutex
	path string
}

// Accept checks a succession and records it (and saves it, after
// LoadSuccessions): whether it's new here.
func Accept(s Succession, ta TrustAnchors) (bool, error) {
	if Retired(s.Old) {
		return false, nil // the first of a key wins
	}
	if err := s.Verify(ta); err != nil {
		return false, err
	}
	if !Retire(s) {
		return false, nil
	}
	saveSuccessions()
	return true, nil
}

// LoadSuccessions takes in the successions saved at path (this device's
// own record of them; with ta, checked again) and saves new ones there
// from now on.
func LoadSuccessions(path string, ta *TrustAnchors) {
	successionFile.Lock()
	successionFile.path = path
	successionFile.Unlock()
	raw, err := os.ReadFile(path)
	if err != nil {
		return
	}
	var l []Succession
	if json.Unmarshal(raw, &l) != nil {
		return
	}
	// A key's successor may itself have been succeeded: oldest first.
	sort.Slice(l, func(i, j int) bool { return l[i].At < l[j].At })
	for _, s := range l {
		if ta == nil || s.Verify(*ta) == nil {
			Retire(s)
		}
	}
}

func saveSuccessions() {
	successionFile.Lock()
	defer successionFile.Unlock()
	if successionFile.path == "" {
		return
	}
	l := Successions()
	sort.Slice(l, func(i, j int) bool { return l[i].At < l[j].At })
	b, _ := json.MarshalIndent(l, "", "  ")
	tmp := successionFile.path + ".tmp"
	if os.WriteFile(tmp, b, 0o600) == nil {
		_ = os.Rename(tmp, successionFile.path)
	}
}
