package revocation

import (
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"sync"
	"time"

	"ratlines/pkg/cert"
)

// Tombstone is a signed statement that a WireGuard public key must no
// longer be trusted. Any device with the CapRevoke or CapAdmin
// capability can issue one.
//
// Tombstones are sticky: once a node has seen one and verified the
// signature, it republishes it on every gossip announcement so the
// revocation spreads even if the revoking node goes offline.
type Tombstone struct {
	// RevokedKey is the WireGuard public key being revoked.
	RevokedKey string `json:"revoked_key"`
	// Reason is a human-readable explanation (optional).
	Reason string `json:"reason,omitempty"`
	// RevokedAt is when the tombstone was created.
	RevokedAt int64 `json:"revoked_at"`
	// Issuer is the hex Ed25519 public key of the device that issued
	// the revocation.
	Issuer string `json:"issuer"`
	// Signature is the Ed25519 signature over the payload.
	Signature string `json:"signature"`
}

type tombstonePayload struct {
	RevokedKey string `json:"revoked_key"`
	Reason     string `json:"reason,omitempty"`
	RevokedAt  int64  `json:"revoked_at"`
	Issuer     string `json:"issuer"`
}

func (t Tombstone) payload() tombstonePayload {
	return tombstonePayload{
		RevokedKey: t.RevokedKey,
		Reason:     t.Reason,
		RevokedAt:  t.RevokedAt,
		Issuer:     t.Issuer,
	}
}

// SignTombstone creates a signed revocation for the given WireGuard key.
func SignTombstone(revokedKey, reason string, signer *cert.SigningIdentity) (Tombstone, error) {
	if revokedKey == "" {
		return Tombstone{}, fmt.Errorf("revocation: revoked_key is required")
	}

	t := Tombstone{
		RevokedKey: revokedKey,
		Reason:     reason,
		RevokedAt:  time.Now().UTC().Unix(),
		Issuer:     signer.PublicKeyHex(),
	}

	payload, err := json.Marshal(t.payload())
	if err != nil {
		return Tombstone{}, err
	}
	sig := ed25519.Sign(signer.Private, payload)
	t.Signature = hex.EncodeToString(sig)
	return t, nil
}

// Verify checks that the tombstone is signed by one of the trust
// anchors (owners) or by any key in the additional set (devices
// holding CapRevoke).
func (t Tombstone) Verify(anchors cert.TrustAnchors, revokers []string) error {
	if t.RevokedKey == "" {
		return fmt.Errorf("revocation: missing revoked_key")
	}

	issuerKey, err := cert.ParsePublicKey(t.Issuer)
	if err != nil {
		return fmt.Errorf("revocation: bad issuer: %w", err)
	}

	trusted := anchors.Contains(t.Issuer)
	if !trusted {
		for _, r := range revokers {
			if r == t.Issuer {
				trusted = true
				break
			}
		}
	}
	if !trusted {
		return fmt.Errorf("revocation: issuer %s is not authorized to revoke", t.Issuer)
	}

	sig, err := hex.DecodeString(t.Signature)
	if err != nil {
		return fmt.Errorf("revocation: bad signature encoding: %w", err)
	}

	payload, err := json.Marshal(t.payload())
	if err != nil {
		return err
	}
	if !ed25519.Verify(issuerKey, payload, sig) {
		return fmt.Errorf("revocation: signature verification failed")
	}
	return nil
}

// Store tracks verified tombstones. It is safe for concurrent use from
// the gossip read loop and the sync loop.
type Store struct {
	mu         sync.RWMutex
	tombstones map[string]Tombstone // by revoked key
}

// NewStore creates an empty revocation store.
func NewStore() *Store {
	return &Store{tombstones: make(map[string]Tombstone)}
}

// Add records a verified tombstone. Returns true if it was new.
func (s *Store) Add(t Tombstone) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, exists := s.tombstones[t.RevokedKey]; exists {
		return false
	}
	s.tombstones[t.RevokedKey] = t
	return true
}

// IsRevoked reports whether the key has a tombstone.
func (s *Store) IsRevoked(publicKey string) bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	_, ok := s.tombstones[publicKey]
	return ok
}

// All returns every tombstone for republishing in gossip.
func (s *Store) All() []Tombstone {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]Tombstone, 0, len(s.tombstones))
	for _, t := range s.tombstones {
		out = append(out, t)
	}
	return out
}

// Keys returns the revoked public keys.
func (s *Store) Keys() []string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]string, 0, len(s.tombstones))
	for k := range s.tombstones {
		out = append(out, k)
	}
	return out
}
