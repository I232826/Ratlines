// Package vault is a person's identity as it travels between their
// devices: the owner key that signs their devices, its certificate from
// the network, and the cloud key their private cloud is encrypted with.
// Every device of theirs carries it. It moves sealed to a new device's
// own key when pairing (X25519 together with ML-KEM-768), and it can be
// saved to a drive as a backup, locked with a passphrase if wanted
// (Argon2id). Nobody else ever holds it.
package vault

import (
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/hkdf"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"golang.org/x/crypto/argon2"
	"golang.org/x/crypto/chacha20poly1305"

	"github.com/I232826/Ratlines/pkg/cert"
	"github.com/I232826/Ratlines/pkg/secretfile"
)

const (
	cloudKeyFile = "cloud.key"
	sealKeyFile  = "seal.key"
	oldZKKey     = "zk.key" // the private cloud's key before it belonged to the identity
)

// Bundle is the identity. Mobile devices (phones, tablets, laptops) get
// it without the owner key (Mobile): they can't certify anything, so a
// stolen or tampered one can't make itself a machine that configures
// the others.
type Bundle struct {
	OwnerKey  string         `json:"owner_key,omitempty"` // Ed25519 seed, hex; "" on mobile devices
	OwnerCert cert.OwnerCert `json:"owner_cert"`
	CloudKey  string         `json:"cloud_key"` // 32 bytes, hex
	// Network is how to reach the network again: {"coordinator": URL} or
	// {"p2p": <the p2p config>}. Optional.
	Network json.RawMessage `json:"network,omitempty"`
}

// Load reads the identity this device carries; cert.ErrNotOwner if none.
// On a mobile device the owner key is missing (OwnerKey "").
func Load(dir string) (Bundle, error) {
	oc, err := cert.LoadOwnerCert(dir)
	if err != nil {
		return Bundle{}, err
	}
	b := Bundle{OwnerCert: oc}
	if oi, err := cert.LoadOwnerIdentity(dir); err == nil {
		b.OwnerKey, b.OwnerCert = hex.EncodeToString(oi.Key.Private.Seed()), oi.Cert
	} else if !errors.Is(err, cert.ErrNotOwner) {
		return Bundle{}, err
	}
	ck, err := CloudKey(dir)
	if err != nil {
		return Bundle{}, err
	}
	b.CloudKey = hex.EncodeToString(ck[:])
	return b, nil
}

// Mobile is the identity as a mobile device gets it: without the key.
func (b Bundle) Mobile() Bundle {
	b.OwnerKey = ""
	return b
}

// Check makes sure the parts fit together.
func (b Bundle) Check() error {
	if b.OwnerKey != "" {
		seed, err := hex.DecodeString(b.OwnerKey)
		if err != nil || len(seed) != ed25519.SeedSize {
			return errors.New("vault: the owner key is damaged")
		}
		pub := ed25519.NewKeyFromSeed(seed).Public().(ed25519.PublicKey)
		if hex.EncodeToString(pub) != b.OwnerCert.Key {
			return errors.New("vault: the owner certificate is for another key")
		}
	} else if b.OwnerCert.Owner == "" || b.OwnerCert.Key == "" {
		return errors.New("vault: no owner certificate")
	}
	if ck, err := hex.DecodeString(b.CloudKey); err != nil || len(ck) != 32 {
		return errors.New("vault: the cloud key is damaged")
	}
	return nil
}

// Install puts the identity on this device. It refuses to replace a
// different identity already there.
func (b Bundle) Install(dir string) error {
	if err := b.Check(); err != nil {
		return err
	}
	if cur, err := Load(dir); err == nil {
		if cur.OwnerCert.Owner != b.OwnerCert.Owner || cur.OwnerCert.Key != b.OwnerCert.Key {
			return errors.New("vault: this device already carries another identity")
		}
		if b.OwnerKey == "" || cur.OwnerKey != "" {
			return nil
		}
	}
	if b.OwnerKey == "" {
		if err := cert.SaveOwnerCert(dir, b.OwnerCert); err != nil {
			return err
		}
		ck, _ := hex.DecodeString(b.CloudKey)
		return secretfile.Write(filepath.Join(dir, cloudKeyFile), ck, 0o600)
	}
	seed, _ := hex.DecodeString(b.OwnerKey)
	priv := ed25519.NewKeyFromSeed(seed)
	if _, err := cert.LoadOwnerKey(dir); err != nil {
		if err := cert.SaveOwnerKey(dir, &cert.SigningIdentity{Private: priv, Public: priv.Public().(ed25519.PublicKey)}); err != nil {
			return err
		}
	}
	if err := cert.SaveOwnerCert(dir, b.OwnerCert); err != nil {
		return err
	}
	ck, _ := hex.DecodeString(b.CloudKey)
	return secretfile.Write(filepath.Join(dir, cloudKeyFile), ck, 0o600)
}

// CloudKey is the cloud key of the identity this device carries, made on
// first use. A device that kept its private cloud's key itself (older
// versions) keeps that one, so its files stay readable.
func CloudKey(dir string) (*[32]byte, error) {
	var k [32]byte
	if raw, err := secretfile.Read(filepath.Join(dir, cloudKeyFile)); err == nil && len(raw) == 32 {
		copy(k[:], raw)
		return &k, nil
	}
	if _, err := cert.LoadOwnerKey(dir); err != nil {
		return nil, cert.ErrNotOwner // no identity here: no cloud key either
	}
	if raw, err := secretfile.Read(filepath.Join(dir, oldZKKey)); err == nil && len(raw) == 32 {
		copy(k[:], raw)
	} else {
		rand.Read(k[:])
	}
	if err := secretfile.Write(filepath.Join(dir, cloudKeyFile), k[:], 0o600); err != nil {
		return nil, err
	}
	return &k, nil
}

// --- sealing to a device

// SealKey is a device's key for receiving an identity: X25519 and
// ML-KEM-768 together, so it stays sealed if either is ever broken.
type SealKey struct {
	x  *ecdh.PrivateKey
	kd *mlkem.DecapsulationKey768
}

// LoadOrCreateSealKey keeps the device's seal key in dir.
func LoadOrCreateSealKey(dir string) (*SealKey, error) {
	p := filepath.Join(dir, sealKeyFile)
	if raw, err := secretfile.Read(p); err == nil && len(raw) == 32+64 {
		x, err1 := ecdh.X25519().NewPrivateKey(raw[:32])
		kd, err2 := mlkem.NewDecapsulationKey768(raw[32:])
		if err1 == nil && err2 == nil {
			return &SealKey{x, kd}, nil
		}
	}
	x, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	kd, err := mlkem.GenerateKey768()
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	if err := secretfile.Write(p, append(x.Bytes(), kd.Bytes()...), 0o600); err != nil {
		return nil, err
	}
	return &SealKey{x, kd}, nil
}

// Public is what the device hands out (hex).
func (k *SealKey) Public() string {
	return hex.EncodeToString(append(k.x.PublicKey().Bytes(), k.kd.EncapsulationKey().Bytes()...))
}

const sealInfo = "ratlines-identity-seal-v1"

func sealKey(mlkemShared, xShared, kemCT, ephPub, rcptX []byte) ([]byte, error) {
	ikm := append(append([]byte{}, mlkemShared...), xShared...)
	info := append(append(append([]byte(sealInfo), kemCT...), ephPub...), rcptX...)
	return hkdf.Key(sha256.New, ikm, nil, string(info), chacha20poly1305.KeySize)
}

// Seal seals the identity to the device whose public seal key is pub.
func (b Bundle) Seal(pub string) ([]byte, error) {
	plain, _ := json.Marshal(b)
	return SealBytes(plain, pub)
}

// Open opens an identity sealed to this device.
func (k *SealKey) Open(sealed []byte) (Bundle, error) {
	plain, err := k.OpenBytes(sealed)
	if err != nil {
		return Bundle{}, err
	}
	var b Bundle
	if err := json.Unmarshal(plain, &b); err != nil {
		return Bundle{}, err
	}
	return b, b.Check()
}

// SealBytes seals plain to the device whose public seal key is pub.
func SealBytes(plain []byte, pub string) ([]byte, error) {
	raw, err := hex.DecodeString(pub)
	if err != nil || len(raw) != 32+mlkem.EncapsulationKeySize768 {
		return nil, errors.New("vault: not a device's seal key")
	}
	rx, err := ecdh.X25519().NewPublicKey(raw[:32])
	if err != nil {
		return nil, err
	}
	ek, err := mlkem.NewEncapsulationKey768(raw[32:])
	if err != nil {
		return nil, err
	}
	mShared, kemCT := ek.Encapsulate()
	eph, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	xShared, err := eph.ECDH(rx)
	if err != nil {
		return nil, err
	}
	key, err := sealKey(mShared, xShared, kemCT, eph.PublicKey().Bytes(), raw[:32])
	if err != nil {
		return nil, err
	}
	aead, _ := chacha20poly1305.NewX(key)
	nonce := make([]byte, aead.NonceSize())
	rand.Read(nonce)
	out := append(append(append([]byte{}, kemCT...), eph.PublicKey().Bytes()...), nonce...)
	return aead.Seal(out, nonce, plain, []byte(sealInfo)), nil
}

// OpenBytes opens what was sealed to this device.
func (k *SealKey) OpenBytes(sealed []byte) ([]byte, error) {
	ns := chacha20poly1305.NonceSizeX
	ctLen := mlkem.CiphertextSize768
	if len(sealed) < ctLen+32+ns+16 {
		return nil, errors.New("vault: sealed data too short")
	}
	kemCT, ephPub, nonce, body := sealed[:ctLen], sealed[ctLen:ctLen+32], sealed[ctLen+32:ctLen+32+ns], sealed[ctLen+32+ns:]
	mShared, err := k.kd.Decapsulate(kemCT)
	if err != nil {
		return nil, err
	}
	ep, err := ecdh.X25519().NewPublicKey(ephPub)
	if err != nil {
		return nil, err
	}
	xShared, err := k.x.ECDH(ep)
	if err != nil {
		return nil, err
	}
	key, err := sealKey(mShared, xShared, kemCT, ephPub, k.x.PublicKey().Bytes())
	if err != nil {
		return nil, err
	}
	aead, _ := chacha20poly1305.NewX(key)
	plain, err := aead.Open(nil, nonce, body, []byte(sealInfo))
	if err != nil {
		return nil, errors.New("vault: it wasn't sealed to this device")
	}
	return plain, nil
}

// --- a new cloud key

const cloudVerFile = "cloud.ver"

// CloudVersion is which cloud key this device has (0: the first).
func CloudVersion(dir string) uint64 {
	raw, err := os.ReadFile(filepath.Join(dir, cloudVerFile))
	if err != nil {
		return 0
	}
	v, _ := strconv.ParseUint(strings.TrimSpace(string(raw)), 10, 64)
	return v
}

// SetCloudKey replaces the cloud key with a newer one (version above the
// one here); the old one is gone from this device.
func SetCloudKey(dir string, key *[32]byte, version uint64) error {
	if version <= CloudVersion(dir) {
		return errors.New("vault: not a newer cloud key")
	}
	if err := secretfile.Write(filepath.Join(dir, cloudKeyFile), key[:], 0o600); err != nil {
		return err
	}
	os.Remove(filepath.Join(dir, oldZKKey))
	return os.WriteFile(filepath.Join(dir, cloudVerFile), []byte(strconv.FormatUint(version, 10)), 0o600)
}

// --- backups

// backupFile is what goes on the drive.
type backupFile struct {
	Ratlines int    `json:"ratlines_backup"`
	Lock     string `json:"lock"` // "none" or "argon2id"
	Salt     []byte `json:"salt,omitempty"`
	Time     uint32 `json:"t,omitempty"`
	Memory   uint32 `json:"m,omitempty"` // KiB
	Threads  uint8  `json:"p,omitempty"`
	Nonce    []byte `json:"nonce,omitempty"`
	Data     []byte `json:"data"`
}

// Backup is the identity as a file. With a passphrase, it only opens with
// it; without one, whoever has the file has the identity.
func (b Bundle) Backup(passphrase string) ([]byte, error) {
	if b.OwnerKey == "" {
		return nil, errors.New("vault: mobile devices don't carry your key: make the backup on one of your stationary machines")
	}
	plain, err := json.Marshal(b)
	if err != nil {
		return nil, err
	}
	f := backupFile{Ratlines: 1, Lock: "none", Data: plain}
	if passphrase != "" {
		f.Lock, f.Time, f.Memory, f.Threads = "argon2id", 3, 64*1024, 4
		f.Salt = make([]byte, 16)
		rand.Read(f.Salt)
		key := argon2.IDKey([]byte(passphrase), f.Salt, f.Time, f.Memory, f.Threads, chacha20poly1305.KeySize)
		aead, _ := chacha20poly1305.NewX(key)
		f.Nonce = make([]byte, aead.NonceSize())
		rand.Read(f.Nonce)
		f.Data = aead.Seal(nil, f.Nonce, plain, []byte("ratlines-backup-v1"))
	}
	return json.MarshalIndent(f, "", "  ")
}

// ErrPassphrase: the backup is locked and the passphrase is missing or wrong.
var ErrPassphrase = errors.New("vault: that passphrase doesn't open this backup")

// Locked reports whether a backup needs a passphrase.
func Locked(raw []byte) bool {
	var f backupFile
	return json.Unmarshal(raw, &f) == nil && f.Lock == "argon2id"
}

// ReadBackup opens a backup file.
func ReadBackup(raw []byte, passphrase string) (Bundle, error) {
	var f backupFile
	if err := json.Unmarshal(raw, &f); err != nil || f.Ratlines != 1 {
		return Bundle{}, errors.New("vault: that's not a Ratlines backup")
	}
	plain := f.Data
	switch f.Lock {
	case "none":
	case "argon2id":
		if f.Memory > 1<<21 || f.Time > 20 || f.Threads == 0 {
			return Bundle{}, errors.New("vault: the backup asks for unreasonable work")
		}
		key := argon2.IDKey([]byte(passphrase), f.Salt, f.Time, f.Memory, f.Threads, chacha20poly1305.KeySize)
		aead, _ := chacha20poly1305.NewX(key)
		var err error
		if plain, err = aead.Open(nil, f.Nonce, f.Data, []byte("ratlines-backup-v1")); err != nil {
			return Bundle{}, ErrPassphrase
		}
	default:
		return Bundle{}, fmt.Errorf("vault: unknown lock %q", f.Lock)
	}
	var b Bundle
	if err := json.Unmarshal(plain, &b); err != nil {
		return Bundle{}, err
	}
	return b, b.Check()
}
