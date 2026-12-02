// Package cert implements per-device certificates that bind a device
// name to its WireGuard public key, its Ed25519 signing key, and its
// assigned roles — signed by any device holding the owner role.
//
// Multiple owners can coexist: each has its own signing key, and a cert
// signed by ANY owner is valid. Losing one owner doesn't break enrollment.
//
// Two layers of verification:
//  1. Certificate: proves an owner authorized this device to use this
//     name with this key and these roles.
//  2. Record signature: proves the gossip record was published by the
//     device that holds the certificate (prevents replay attacks).
package cert

import (
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"time"
)

// Certificate binds a device identity to its keys and roles, signed by
// an owner. The Signature field covers everything else — changing any
// field invalidates it.
type Certificate struct {
	Name       string   `json:"name"`
	PublicKey  string   `json:"public_key"`  // WireGuard public key (base64)
	SigningKey string   `json:"signing_key"` // device's own Ed25519 public key (hex)
	Roles      []string `json:"roles"`
	IssuedAt   int64    `json:"issued_at"`  // unix seconds
	ExpiresAt  int64    `json:"expires_at"` // unix seconds; 0 = no expiry
	Issuer     string   `json:"issuer"`     // issuer's Ed25519 public key (hex)
	// Owner is who the device belongs to: a pseudonymous user ID (see
	// owner.go), and the username they chose. Optional; signed when set.
	Owner     string `json:"owner,omitempty"`
	OwnerName string `json:"owner_name,omitempty"`
	// Delegation is set when the owner's key (not a trust anchor) issued
	// this certificate: the anchor-signed owner certificate (delegation.go).
	Delegation *OwnerCert `json:"delegation,omitempty"`
	// Mobile: a phone or tablet. Its owner's other machines don't take
	// configuration from it (a lost phone mustn't reconfigure servers).
	Mobile    bool   `json:"mobile,omitempty"`
	Signature string `json:"signature"` // Ed25519 signature over the payload (hex)
}

// certPayload is the canonical form that gets signed — everything in a
// Certificate except the Signature itself.
type certPayload struct {
	Name       string   `json:"name"`
	PublicKey  string   `json:"public_key"`
	SigningKey string   `json:"signing_key"`
	Roles      []string `json:"roles"`
	IssuedAt   int64    `json:"issued_at"`
	ExpiresAt  int64    `json:"expires_at"`
	Issuer     string   `json:"issuer"`
	// omitempty keeps certificates without an owner signing (and so
	// verifying) exactly as before.
	Owner      string     `json:"owner,omitempty"`
	OwnerName  string     `json:"owner_name,omitempty"`
	Delegation *OwnerCert `json:"delegation,omitempty"`
	Mobile     bool       `json:"mobile,omitempty"`
}

func (c Certificate) payload() certPayload {
	return certPayload{
		Name:       c.Name,
		PublicKey:  c.PublicKey,
		SigningKey: c.SigningKey,
		Roles:      c.Roles,
		IssuedAt:   c.IssuedAt,
		ExpiresAt:  c.ExpiresAt,
		Issuer:     c.Issuer,
		Owner:      c.Owner,
		OwnerName:  c.OwnerName,
		Delegation: c.Delegation,
		Mobile:     c.Mobile,
	}
}

// SignCertificate creates a certificate for a device, signed by the
// given owner's signing key. The issuer field is set automatically.
func SignCertificate(
	name string,
	wgPubKey string,
	deviceSigningKey string,
	roles []string,
	expiresAt time.Time,
	issuer *SigningIdentity,
) (Certificate, error) {
	return SignOwnedCertificate(name, wgPubKey, deviceSigningKey, roles, expiresAt, Owner{}, issuer)
}

// SignOwnedCertificate is SignCertificate naming the device's owner.
func SignOwnedCertificate(
	name string,
	wgPubKey string,
	deviceSigningKey string,
	roles []string,
	expiresAt time.Time,
	owner Owner,
	issuer *SigningIdentity,
) (Certificate, error) {
	if name == "" || wgPubKey == "" || deviceSigningKey == "" {
		return Certificate{}, fmt.Errorf("cert: name, public_key, and signing_key are all required")
	}
	if len(roles) == 0 {
		return Certificate{}, fmt.Errorf("cert: at least one role is required")
	}

	now := time.Now().UTC()
	c := Certificate{
		Name:       name,
		PublicKey:  wgPubKey,
		SigningKey: deviceSigningKey,
		Roles:      roles,
		IssuedAt:   now.Unix(),
		Issuer:     issuer.PublicKeyHex(),
		Owner:      owner.ID,
		OwnerName:  owner.Name,
	}
	if !expiresAt.IsZero() {
		c.ExpiresAt = expiresAt.Unix()
	}

	payload, err := json.Marshal(c.payload())
	if err != nil {
		return Certificate{}, fmt.Errorf("cert: marshal payload: %w", err)
	}
	sig := ed25519.Sign(issuer.Private, payload)
	c.Signature = hex.EncodeToString(sig)
	return c, nil
}

// TrustAnchors is a set of owner signing public keys that are trusted
// to issue certificates. A cert is valid if its Issuer is in this set.
type TrustAnchors struct {
	keys map[string]ed25519.PublicKey // hex → key
	// only, if set: a private network, where only this owner's devices
	// count (PrivateAnchors).
	only string
	// ever: what counted once counts (Ever).
	ever bool
}

// Ever is the trust set that takes what its anchors led to at any time: a
// retired key's signatures and expired certificates too. Only for what
// must not be undone by retiring a key (a stolen machine's owners).
func (ta TrustAnchors) Ever() TrustAnchors {
	ta.ever = true
	return ta
}

// PrivateAnchors is the trust set of one owner's private network: rooted
// in the owner key the network was made with, and nobody else's devices
// count, whoever certified them. The root certifies itself only; its
// successors come from the key before them (succession.go), so no
// separate key has to be kept that could let a stolen device back in.
func PrivateAnchors(rootKey, owner string) (TrustAnchors, error) {
	if owner == "" {
		return TrustAnchors{}, fmt.Errorf("cert: a private network needs its owner")
	}
	ta, err := NewTrustAnchors([]string{rootKey})
	ta.only = owner
	return ta, err
}

// Private is the owner whose private network this is ("": not private).
func (ta TrustAnchors) Private() string { return ta.only }

// NewTrustAnchors builds a trust set from hex-encoded public keys.
func NewTrustAnchors(hexKeys []string) (TrustAnchors, error) {
	ta := TrustAnchors{keys: make(map[string]ed25519.PublicKey, len(hexKeys))}
	for _, h := range hexKeys {
		pk, err := ParsePublicKey(h)
		if err != nil {
			return TrustAnchors{}, fmt.Errorf("cert: bad trust anchor %q: %w", h, err)
		}
		ta.keys[h] = pk
	}
	return ta, nil
}

// Contains reports whether the hex key is a trust anchor.
func (ta TrustAnchors) Contains(hexKey string) bool {
	_, ok := ta.keys[hexKey]
	return ok
}

// Verify checks that the certificate is:
//   - signed by one of the trust anchors
//   - not expired (if ExpiresAt is set)
//   - structurally valid (non-empty required fields)
func (c Certificate) Verify(ta TrustAnchors) error {
	if c.Name == "" || c.PublicKey == "" || c.SigningKey == "" {
		return fmt.Errorf("cert: missing required field")
	}
	if len(c.Roles) == 0 {
		return fmt.Errorf("cert: no roles")
	}

	if ta.only != "" && (c.Owner != ta.only || c.Delegation == nil) {
		return fmt.Errorf("cert: this is a private network: only its owner's devices count")
	}
	if c.Delegation != nil { // issued by an owner key, certified by an anchor
		if err := c.verifyDelegated(ta); err != nil {
			return err
		}
		if !ta.ever && c.ExpiresAt != 0 && time.Unix(c.ExpiresAt, 0).Before(time.Now()) {
			return fmt.Errorf("cert: expired at %s", time.Unix(c.ExpiresAt, 0).UTC())
		}
		return nil
	}
	issuerKey, ok := ta.keys[c.Issuer]
	if !ok {
		return fmt.Errorf("cert: issuer %s is not a trust anchor", c.Issuer)
	}

	sig, err := hex.DecodeString(c.Signature)
	if err != nil {
		return fmt.Errorf("cert: bad signature encoding: %w", err)
	}

	payload, err := json.Marshal(c.payload())
	if err != nil {
		return fmt.Errorf("cert: marshal payload: %w", err)
	}
	if !ed25519.Verify(issuerKey, payload, sig) {
		return fmt.Errorf("cert: signature verification failed")
	}

	if !ta.ever && c.ExpiresAt != 0 && time.Unix(c.ExpiresAt, 0).Before(time.Now()) {
		return fmt.Errorf("cert: expired at %s", time.Unix(c.ExpiresAt, 0).UTC())
	}

	return nil
}

// ExpiresWithin reports whether the certificate expires within the given
// duration. Returns false if ExpiresAt is zero (no expiry set).
func (c Certificate) ExpiresWithin(d time.Duration) bool {
	if c.ExpiresAt == 0 {
		return false
	}
	return time.Unix(c.ExpiresAt, 0).Before(time.Now().Add(d))
}

// Expired reports whether the certificate has already expired.
func (c Certificate) Expired() bool {
	if c.ExpiresAt == 0 {
		return false
	}
	return time.Unix(c.ExpiresAt, 0).Before(time.Now())
}

// RenewCertificate re-signs an existing certificate with a new expiry,
// preserving the original name, keys, and roles. The issuer may be a
// different owner than the original.
func RenewCertificate(old Certificate, newExpiry time.Time, issuer *SigningIdentity) (Certificate, error) {
	return SignOwnedCertificate(old.Name, old.PublicKey, old.SigningKey, old.Roles, newExpiry, Owner{ID: old.Owner, Name: old.OwnerName}, issuer)
}

// SignedRecord is a gossip record wrapped with the device's certificate
// and a signature proving the record was published by the cert holder.
type SignedRecord struct {
	Record    json.RawMessage `json:"record"`
	Cert      Certificate     `json:"cert"`
	Signature string          `json:"signature"` // hex, over Record bytes
}

// SignRecord signs a serialized record with the device's signing key,
// attaching the device's certificate.
func SignRecord(record []byte, deviceCert Certificate, signer *SigningIdentity) (SignedRecord, error) {
	sig := ed25519.Sign(signer.Private, record)
	return SignedRecord{
		Record:    record,
		Cert:      deviceCert,
		Signature: hex.EncodeToString(sig),
	}, nil
}

// VerifyRecord checks that:
//  1. The certificate is valid (signed by a trust anchor, not expired).
//  2. The record signature was made by the signing key in the certificate.
func (sr SignedRecord) VerifyRecord(ta TrustAnchors) error {
	if err := sr.Cert.Verify(ta); err != nil {
		return fmt.Errorf("cert: record cert invalid: %w", err)
	}

	signerPub, err := ParsePublicKey(sr.Cert.SigningKey)
	if err != nil {
		return fmt.Errorf("cert: bad signing key in cert: %w", err)
	}

	sig, err := hex.DecodeString(sr.Signature)
	if err != nil {
		return fmt.Errorf("cert: bad record signature encoding: %w", err)
	}

	if !ed25519.Verify(signerPub, sr.Record, sig) {
		return fmt.Errorf("cert: record signature verification failed (not published by cert holder)")
	}
	return nil
}

// Anchor is the trust anchor a certificate leads back to: its issuer, or
// for a device certified by its owner's key, the owner certificate's.
func (c Certificate) Anchor() string {
	if c.Delegation != nil {
		return c.Delegation.Root()
	}
	return c.Issuer
}
