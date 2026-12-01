package revocation

import (
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"sync"
	"time"

	"github.com/I232826/Ratlines/pkg/cert"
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
	// Kind is KindRevoke (permanent; the zero value, so tombstones from
	// before quarantine existed verify unchanged), KindQuarantine or
	// KindRestore. For a key, the newest quarantine/restore wins.
	Kind Kind `json:"kind,omitempty"`
	// Cert is set on a self-revocation (a device's panic action): the
	// device's own certificate, proving the issuing signing key belongs
	// to the revoked WireGuard key. Not part of the signed payload — the
	// cert is authenticated by the trust anchors on its own.
	Cert *cert.Certificate `json:"cert,omitempty"`
	// By and Target are set when an owner's device cuts off another of
	// the same owner's devices without revoke rights: the issuing
	// device's certificate and the cut-off device's. Both chain to the
	// trust anchors on their own and name the same owner, so any node can
	// check it, even one that never saw the cut-off device (or no longer
	// does). Not part of the signed payload, like Cert.
	By     *cert.Certificate `json:"by,omitempty"`
	Target *cert.Certificate `json:"target,omitempty"`
}

// Kind distinguishes permanent revocation from (restorable) quarantine.
type Kind string

const (
	KindRevoke     Kind = ""
	KindQuarantine Kind = "quarantine"
	KindRestore    Kind = "restore"
)

type tombstonePayload struct {
	RevokedKey string `json:"revoked_key"`
	Reason     string `json:"reason,omitempty"`
	RevokedAt  int64  `json:"revoked_at"`
	Issuer     string `json:"issuer"`
	Kind       Kind   `json:"kind,omitempty"`
}

func (t Tombstone) payload() tombstonePayload {
	return tombstonePayload{
		RevokedKey: t.RevokedKey,
		Reason:     t.Reason,
		RevokedAt:  t.RevokedAt,
		Issuer:     t.Issuer,
		Kind:       t.Kind,
	}
}

// SignTombstone creates a signed revocation for the given WireGuard key.
func SignTombstone(revokedKey, reason string, signer *cert.SigningIdentity) (Tombstone, error) {
	return Sign(KindRevoke, revokedKey, reason, signer)
}

// SignSelfRevocation is a device revoking its own key (panic). It
// carries the device's cert so any node can check the issuer really is
// that device, without needing the issuer to hold revoke rights.
func SignSelfRevocation(deviceCert cert.Certificate, reason string, signer *cert.SigningIdentity) (Tombstone, error) {
	return SignSelf(KindRevoke, deviceCert, reason, signer)
}

// SignSelf is a device revoking or quarantining itself (autopanic).
func SignSelf(kind Kind, deviceCert cert.Certificate, reason string, signer *cert.SigningIdentity) (Tombstone, error) {
	if kind == KindRestore {
		return Tombstone{}, fmt.Errorf("revocation: a device can't restore itself")
	}
	t, err := Sign(kind, deviceCert.PublicKey, reason, signer)
	if err != nil {
		return t, err
	}
	t.Cert = &deviceCert
	return t, nil
}

// SignOwn is an owner's device revoking or quarantining another device of
// the same owner: it carries both certificates as the proof.
func SignOwn(kind Kind, by, target cert.Certificate, reason string, signer *cert.SigningIdentity, at int64) (Tombstone, error) {
	if kind == KindRestore {
		return Tombstone{}, fmt.Errorf("revocation: restoring takes revoke rights")
	}
	if by.Owner == "" || by.Owner != target.Owner {
		return Tombstone{}, fmt.Errorf("revocation: %s isn't the same owner's device", target.Name)
	}
	t, err := SignAt(kind, target.PublicKey, reason, signer, at)
	if err != nil {
		return t, err
	}
	t.By, t.Target = &by, &target
	return t, nil
}

// Sign creates a signed tombstone of the given kind, stamped now.
func Sign(kind Kind, revokedKey, reason string, signer *cert.SigningIdentity) (Tombstone, error) {
	return SignAt(kind, revokedKey, reason, signer, time.Now().UTC().UnixMilli())
}

// SignAt is Sign with an explicit timestamp (unix milliseconds); see
// Store.NextStamp.
func SignAt(kind Kind, revokedKey, reason string, signer *cert.SigningIdentity, at int64) (Tombstone, error) {
	if revokedKey == "" {
		return Tombstone{}, fmt.Errorf("revocation: revoked_key is required")
	}
	switch kind {
	case KindRevoke, KindQuarantine, KindRestore:
	default:
		return Tombstone{}, fmt.Errorf("revocation: unknown kind %q", kind)
	}

	t := Tombstone{
		RevokedKey: revokedKey,
		Reason:     reason,
		RevokedAt:  at,
		Issuer:     signer.PublicKeyHex(),
		Kind:       kind,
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
	// Self-revocation and self-quarantine (panic, autopanic): the attached
	// cert, signed by an owner, binds the issuing signing key to the
	// revoked WireGuard key. A device can't restore itself.
	if !trusted && (t.Kind == KindRevoke || t.Kind == KindQuarantine) && t.Cert != nil &&
		t.Cert.Verify(anchors) == nil && t.Cert.SigningKey == t.Issuer && t.Cert.PublicKey == t.RevokedKey {
		trusted = true
	}
	// The owner, about their own device: the issuer's certificate and the
	// cut-off device's, both valid, the same owner.
	if !trusted && t.Kind != KindRestore && t.By != nil && t.Target != nil &&
		t.By.Owner != "" && t.By.Owner == t.Target.Owner &&
		t.By.SigningKey == t.Issuer && t.Target.PublicKey == t.RevokedKey &&
		t.By.Verify(anchors) == nil && t.Target.Verify(anchors) == nil {
		trusted = true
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

// Store tracks verified tombstones. It is safe for concurrent use.
//
// Revocations are permanent. Quarantine and restore are last-writer-wins
// per key (by RevokedAt, ties broken by signature), so every node that
// has seen the same tombstones agrees on who is quarantined.
type Store struct {
	mu         sync.RWMutex
	tombstones map[string]Tombstone // revocations, by revoked key
	quarantine map[string]Tombstone // newest quarantine/restore, by key
}

// NewStore creates an empty revocation store.
func NewStore() *Store {
	return &Store{tombstones: make(map[string]Tombstone), quarantine: make(map[string]Tombstone)}
}

// Add records a verified tombstone. Returns true if it changed anything.
func (s *Store) Add(t Tombstone) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if t.Kind == KindRevoke {
		if _, exists := s.tombstones[t.RevokedKey]; exists {
			return false
		}
		s.tombstones[t.RevokedKey] = t
		return true
	}
	cur, exists := s.quarantine[t.RevokedKey]
	if exists && (cur.RevokedAt > t.RevokedAt || cur.RevokedAt == t.RevokedAt && cur.Signature >= t.Signature) {
		return false
	}
	s.quarantine[t.RevokedKey] = t
	return true
}

// IsRevoked reports whether the key has a revocation tombstone.
func (s *Store) IsRevoked(publicKey string) bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	_, ok := s.tombstones[publicKey]
	return ok
}

// Quarantined returns the newest quarantine for a key, if it is
// currently quarantined (its newest quarantine/restore is a quarantine).
func (s *Store) Quarantined(publicKey string) (Tombstone, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	t, ok := s.quarantine[publicKey]
	return t, ok && t.Kind == KindQuarantine
}

// NextStamp returns a timestamp for a new quarantine/restore of key that
// orders after whatever this store holds for it — so a restore issued
// within the same millisecond as the quarantine it lifts still wins.
func (s *Store) NextStamp(publicKey string) int64 {
	now := time.Now().UTC().UnixMilli()
	s.mu.RLock()
	defer s.mu.RUnlock()
	if cur, ok := s.quarantine[publicKey]; ok && cur.RevokedAt >= now {
		return cur.RevokedAt + 1
	}
	return now
}

// LastRestore returns when a key was last restored (zero if never).
func (s *Store) LastRestore(publicKey string) time.Time {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if t, ok := s.quarantine[publicKey]; ok && t.Kind == KindRestore {
		return time.UnixMilli(t.RevokedAt)
	}
	return time.Time{}
}

// All returns every tombstone for republishing in gossip, including
// restores, which must keep outranking the quarantines they lifted.
func (s *Store) All() []Tombstone {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]Tombstone, 0, len(s.tombstones)+len(s.quarantine))
	for _, t := range s.tombstones {
		out = append(out, t)
	}
	for _, t := range s.quarantine {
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

// QuarantinedKeys returns the keys currently quarantined, with the
// tombstone that did it.
func (s *Store) QuarantinedKeys() []Tombstone {
	s.mu.RLock()
	defer s.mu.RUnlock()
	var out []Tombstone
	for _, t := range s.quarantine {
		if t.Kind == KindQuarantine {
			out = append(out, t)
		}
	}
	return out
}
