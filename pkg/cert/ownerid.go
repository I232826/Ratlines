package cert

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"

	"crypto/ed25519"

	"github.com/I232826/Ratlines/pkg/secretfile"
)

// The owner identity on the main device: the owner key (owner.key, sealed
// like every key, never leaving the device except when the main device is
// replaced) and its owner certificate (owner.cert).
const (
	ownerKeyFile  = "owner.key"
	ownerCertFile = "owner.cert"
)

// OwnerIdentity is this device's owner key and certificate.
type OwnerIdentity struct {
	Key  *SigningIdentity
	Cert OwnerCert
}

// NewOwnerKey makes the owner key in dir; it refuses if one exists.
func NewOwnerKey(dir string) (*SigningIdentity, error) {
	p := filepath.Join(dir, ownerKeyFile)
	if _, err := os.Stat(p); err == nil {
		return LoadOwnerKey(dir)
	}
	si, err := NewSigningIdentity()
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	return si, secretfile.Write(p, []byte(hex.EncodeToString(si.Private.Seed())), 0o600)
}

// LoadOwnerKey reads the owner key.
func LoadOwnerKey(dir string) (*SigningIdentity, error) {
	raw, err := secretfile.Read(filepath.Join(dir, ownerKeyFile))
	if err != nil {
		return nil, err
	}
	seed, err := hex.DecodeString(string(raw))
	if err != nil || len(seed) != ed25519.SeedSize {
		return nil, fmt.Errorf("cert: owner key unreadable")
	}
	priv := ed25519.NewKeyFromSeed(seed)
	return &SigningIdentity{Private: priv, Public: priv.Public().(ed25519.PublicKey)}, nil
}

// SaveOwnerCert stores the owner certificate next to the owner key.
func SaveOwnerCert(dir string, oc OwnerCert) error {
	raw, err := json.MarshalIndent(oc, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(dir, ownerCertFile), raw, 0o600)
}

// The owner key on a mobile device (the owner's only devices are mobile)
// is locked: it signs only while its owner unlocked it (fingerprint or
// PIN on a phone, the system's own prompt on a laptop). The gate says
// whether it's open now; nil: no lock (stationary machines).
var (
	gateMu    sync.Mutex
	ownerGate func() error
)

// ErrOwnerKeyLocked: the owner key is here, but locked.
var ErrOwnerKeyLocked = errors.New("your key is locked on this device: unlock it first")

// SetOwnerKeyGate sets the lock (nil: none).
func SetOwnerKeyGate(f func() error) {
	gateMu.Lock()
	defer gateMu.Unlock()
	ownerGate = f
}

// LoadOwnerIdentity reads the owner key and certificate, to sign with:
// ErrNotOwner when this device holds no owner identity, ErrOwnerKeyLocked
// while it's locked.
func LoadOwnerIdentity(dir string) (*OwnerIdentity, error) {
	o, err := LoadOwnerIdentityUnlocked(dir)
	if err != nil {
		return nil, err
	}
	gateMu.Lock()
	g := ownerGate
	gateMu.Unlock()
	if g != nil {
		if err := g(); err != nil {
			return nil, err
		}
	}
	return o, nil
}

// LoadOwnerIdentityUnlocked reads it whatever the lock says: for the
// device's own housekeeping (letting the key go, taking a new one), never
// to sign for someone.
func LoadOwnerIdentityUnlocked(dir string) (*OwnerIdentity, error) {
	key, err := LoadOwnerKey(dir)
	if errors.Is(err, os.ErrNotExist) {
		return nil, ErrNotOwner
	}
	if err != nil {
		return nil, err
	}
	raw, err := os.ReadFile(filepath.Join(dir, ownerCertFile))
	if errors.Is(err, os.ErrNotExist) {
		return nil, ErrNotOwner
	}
	if err != nil {
		return nil, err
	}
	var oc OwnerCert
	if err := json.Unmarshal(raw, &oc); err != nil {
		return nil, err
	}
	if oc.Key != key.PublicKeyHex() {
		return nil, fmt.Errorf("cert: owner.cert is for another key")
	}
	return &OwnerIdentity{Key: key, Cert: oc}, nil
}

// LoadOwnerCert reads the owner certificate alone: mobile devices carry
// it without the key (only stationary machines hold the key).
func LoadOwnerCert(dir string) (OwnerCert, error) {
	raw, err := os.ReadFile(filepath.Join(dir, ownerCertFile))
	if errors.Is(err, os.ErrNotExist) {
		return OwnerCert{}, ErrNotOwner
	}
	if err != nil {
		return OwnerCert{}, err
	}
	var oc OwnerCert
	return oc, json.Unmarshal(raw, &oc)
}

// DropOwnerKey removes the owner key from dir, keeping its certificate
// (a mobile device, once a stationary machine of the owner holds it).
func DropOwnerKey(dir string) error {
	return os.Remove(filepath.Join(dir, ownerKeyFile))
}

// ErrNotOwner: this device holds no owner identity (it isn't the main
// device).
var ErrNotOwner = errors.New("cert: this device holds no owner identity")

// SaveOwnerKey stores a recovered owner key (refusing to replace one).
func SaveOwnerKey(dir string, k *SigningIdentity) error {
	p := filepath.Join(dir, ownerKeyFile)
	if _, err := os.Stat(p); err == nil {
		return fmt.Errorf("cert: %s already holds an owner key", dir)
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	return secretfile.Write(p, []byte(hex.EncodeToString(k.Private.Seed())), 0o600)
}

// ReplaceOwnerKey puts the owner's new key (after a succession) in place
// of the one dir holds, with its certificate.
func ReplaceOwnerKey(dir string, k *SigningIdentity, oc OwnerCert) error {
	if oc.Key != k.PublicKeyHex() {
		return errors.New("cert: the certificate is for another key")
	}
	if err := secretfile.Write(filepath.Join(dir, ownerKeyFile), []byte(hex.EncodeToString(k.Private.Seed())), 0o600); err != nil {
		return err
	}
	return SaveOwnerCert(dir, oc)
}
