package cert

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"github.com/I232826/ratlines/pkg/secretfile"
	"os"
	"path/filepath"
)

const signingKeyFile = "signing.key"

// SigningIdentity is an Ed25519 keypair used to sign certificates and
// gossip records. Every device generates one; only owners use theirs
// to sign other devices' certificates.
type SigningIdentity struct {
	Private ed25519.PrivateKey
	Public  ed25519.PublicKey
}

// NewSigningIdentity generates a fresh Ed25519 keypair.
func NewSigningIdentity() (*SigningIdentity, error) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("cert: generate signing key: %w", err)
	}
	return &SigningIdentity{Private: priv, Public: pub}, nil
}

// LoadSigningIdentity reads a signing key previously saved by Save.
func LoadSigningIdentity(dir string) (*SigningIdentity, error) {
	raw, err := secretfile.Read(signingKeyPath(dir))
	if err != nil {
		return nil, err
	}
	seed, err := hex.DecodeString(string(raw))
	if err != nil {
		return nil, fmt.Errorf("cert: parse signing key: %w", err)
	}
	if len(seed) != ed25519.SeedSize {
		return nil, fmt.Errorf("cert: signing key has wrong size (%d bytes, want %d)", len(seed), ed25519.SeedSize)
	}
	priv := ed25519.NewKeyFromSeed(seed)
	return &SigningIdentity{
		Private: priv,
		Public:  priv.Public().(ed25519.PublicKey),
	}, nil
}

// LoadOrCreateSigningIdentity loads the signing key from dir, or
// generates and saves a new one if none exists.
func LoadOrCreateSigningIdentity(dir string) (*SigningIdentity, error) {
	si, err := LoadSigningIdentity(dir)
	if err == nil {
		return si, nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	si, err = NewSigningIdentity()
	if err != nil {
		return nil, err
	}
	if err := si.Save(dir); err != nil {
		return nil, err
	}
	return si, nil
}

// Save writes the seed (32 bytes, hex-encoded) with owner-only perms.
func (si *SigningIdentity) Save(dir string) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("cert: create dir: %w", err)
	}
	encoded := hex.EncodeToString(si.Private.Seed())
	return secretfile.Write(signingKeyPath(dir), []byte(encoded), 0o600)
}

// PublicKeyHex returns the public key as a hex string, used as the
// identity in certificates and trust anchor lists.
func (si *SigningIdentity) PublicKeyHex() string {
	return hex.EncodeToString(si.Public)
}

// ParsePublicKey decodes a hex-encoded Ed25519 public key.
func ParsePublicKey(hexKey string) (ed25519.PublicKey, error) {
	raw, err := hex.DecodeString(hexKey)
	if err != nil {
		return nil, fmt.Errorf("cert: bad public key hex: %w", err)
	}
	if len(raw) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("cert: public key has wrong size (%d bytes, want %d)", len(raw), ed25519.PublicKeySize)
	}
	return ed25519.PublicKey(raw), nil
}

func signingKeyPath(dir string) string {
	return filepath.Join(dir, signingKeyFile)
}

// SigningIdentityFromSeedHex is the key with that seed (hex).
func SigningIdentityFromSeedHex(s string) (*SigningIdentity, error) {
	seed, err := hex.DecodeString(s)
	if err != nil || len(seed) != ed25519.SeedSize {
		return nil, fmt.Errorf("cert: not a key")
	}
	priv := ed25519.NewKeyFromSeed(seed)
	return &SigningIdentity{Private: priv, Public: priv.Public().(ed25519.PublicKey)}, nil
}
