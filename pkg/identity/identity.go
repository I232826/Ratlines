package identity

import (
	"errors"
	"fmt"
	"github.com/I232826/Ratlines/pkg/secretfile"
	"os"
	"path/filepath"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

// Identity is a device's WireGuard keypair. The private key is generated
// locally and is never expected to leave the device — Save/Load persist
// it to a local file only.
type Identity struct {
	PrivateKey wgtypes.Key
	PublicKey  wgtypes.Key
}

// New generates a fresh Identity with a new random keypair.
func New() (*Identity, error) {
	priv, err := wgtypes.GeneratePrivateKey()
	if err != nil {
		return nil, fmt.Errorf("identity: generate private key: %w", err)
	}
	return &Identity{
		PrivateKey: priv,
		PublicKey:  priv.PublicKey(),
	}, nil
}

// Load reads an Identity previously written by Save from dir.
func Load(dir string) (*Identity, error) {
	raw, err := secretfile.Read(privateKeyPath(dir))
	if err != nil {
		return nil, err
	}
	priv, err := wgtypes.ParseKey(string(raw))
	if err != nil {
		return nil, fmt.Errorf("identity: parse private key: %w", err)
	}
	return &Identity{
		PrivateKey: priv,
		PublicKey:  priv.PublicKey(),
	}, nil
}

// LoadOrCreate loads the Identity in dir, generating and saving a new one
// if none exists yet.
func LoadOrCreate(dir string) (*Identity, error) {
	id, err := Load(dir)
	if err == nil {
		return id, nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	id, err = New()
	if err != nil {
		return nil, err
	}
	if err := id.Save(dir); err != nil {
		return nil, err
	}
	return id, nil
}

// Save writes the private key to dir with owner-only permissions. The
// public key is derivable from it and is not stored separately.
func (id *Identity) Save(dir string) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("identity: create dir: %w", err)
	}
	path := privateKeyPath(dir)
	if err := secretfile.Write(path, []byte(id.PrivateKey.String()), 0o600); err != nil {
		return fmt.Errorf("identity: write private key: %w", err)
	}
	return nil
}

func privateKeyPath(dir string) string {
	return filepath.Join(dir, "private.key")
}
