// Package secretfile reads and writes the files that hold private keys.
//
// By default they are plain files (mode 0600). With a key set (SetKey) —
// on Android, a data key wrapped by the hardware-backed Keystore; on
// Linux, one sealed by the TPM (pkg/tpmkey) — files are written sealed
// (XChaCha20-Poly1305, bound to the file's name), and a plain file found
// on reading is sealed in place. A copy of the app's files is then
// useless without that phone's Keystore, and destroying the Keystore key
// destroys every copy at once.
package secretfile

import (
	"bytes"
	"crypto/rand"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"

	"golang.org/x/crypto/chacha20poly1305"
)

var magic = []byte("RLSEALED1\n")

var (
	mu  sync.RWMutex
	key []byte
)

// ErrSealed means a file is sealed and no key (or the wrong key) is set.
var ErrSealed = errors.New("this key file is sealed with another key (the device's keystore or TPM)")

// SetKey turns sealing on with a 32-byte key (nil turns it off).
func SetKey(k []byte) error {
	if k != nil && len(k) != chacha20poly1305.KeySize {
		return fmt.Errorf("secretfile: key must be %d bytes", chacha20poly1305.KeySize)
	}
	mu.Lock()
	key = append([]byte(nil), k...)
	if k == nil {
		key = nil
	}
	mu.Unlock()
	return nil
}

// Sealing reports whether files are being sealed.
func Sealing() bool {
	mu.RLock()
	defer mu.RUnlock()
	return key != nil
}

// IsSealed reports whether data is a sealed file's contents.
func IsSealed(data []byte) bool { return bytes.HasPrefix(data, magic) }

// Read returns a key file's contents, unsealing it if needed.
func Read(path string) ([]byte, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	mu.RLock()
	k := key
	mu.RUnlock()
	if IsSealed(raw) {
		if k == nil {
			return nil, fmt.Errorf("%s: %w", filepath.Base(path), ErrSealed)
		}
		aead, _ := chacha20poly1305.NewX(k)
		body := raw[len(magic):]
		if len(body) < aead.NonceSize() {
			return nil, fmt.Errorf("%s: damaged", filepath.Base(path))
		}
		plain, err := aead.Open(nil, body[:aead.NonceSize()], body[aead.NonceSize():], []byte(filepath.Base(path)))
		if err != nil {
			return nil, fmt.Errorf("%s: %w", filepath.Base(path), ErrSealed)
		}
		return plain, nil
	}
	if k != nil {
		// A plain file while sealing: seal it now.
		if err := Write(path, raw, 0o600); err != nil {
			return nil, err
		}
	}
	return raw, nil
}

// Write stores a key file (sealed if a key is set), atomically.
func Write(path string, data []byte, perm os.FileMode) error {
	mu.RLock()
	k := key
	mu.RUnlock()
	out := data
	if k != nil {
		aead, _ := chacha20poly1305.NewX(k)
		nonce := make([]byte, aead.NonceSize())
		if _, err := rand.Read(nonce); err != nil {
			return err
		}
		out = append(append(append([]byte(nil), magic...), nonce...), aead.Seal(nil, nonce, data, []byte(filepath.Base(path)))...)
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, out, perm); err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		os.Remove(tmp)
		return err
	}
	return nil
}
