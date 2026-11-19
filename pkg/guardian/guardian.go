// Package guardian keeps an owner's identity recoverable without any file
// or password (certificates only, SHARING.md 8a). The owner key is split
// k-of-n (Shamir) onto devices of people the owner chose, inside Ratlines;
// fewer than k shares reveal nothing about it.
//
// Recovery, when every device of the owner is gone: the new device makes a
// throwaway X25519 key and shows a short code derived from it. The owner
// tells each guardian the code (in person, by phone); a guardian who
// recognises the owner enters it, and their device encrypts its share to
// that key. The coordinator only relays sealed shares. It can't slip its
// own key in, because the code would change.
package guardian

import (
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base32"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"

	"golang.org/x/crypto/chacha20poly1305"
	"golang.org/x/crypto/hkdf"

	"ratlines/pkg/cert"
)

// Share is one guardian's part of an owner key. The owner certificate is
// public; it lets the guardian show whose share it is, and the recovering
// device check what it put back together.
type Share struct {
	Owner     string         `json:"owner"`
	X         byte           `json:"x"`
	K         int            `json:"k"`
	N         int            `json:"n"`
	Y         []byte         `json:"y"`
	OwnerCert cert.OwnerCert `json:"owner_cert"`
	Created   time.Time      `json:"created"`
}

// Recovered is what k shares give back: the owner identity, and the key to
// the owner's files in the zero-knowledge cloud (if there was one).
type Recovered struct {
	Owner *cert.OwnerIdentity
	ZKKey []byte
}

// Split cuts the owner key (and the zero-knowledge cloud's key, if any)
// into n shares, any k of which recover them.
func Split(o *cert.OwnerIdentity, zkKey []byte, k, n int) ([]Share, error) {
	if len(zkKey) != 0 && len(zkKey) != 32 {
		return nil, errors.New("guardian: the cloud key should be 32 bytes")
	}
	ys, err := split(append(append([]byte{}, o.Key.Private.Seed()...), zkKey...), k, n)
	if err != nil {
		return nil, err
	}
	now := time.Now().UTC()
	out := make([]Share, n)
	for i, y := range ys {
		out[i] = Share{Owner: o.Cert.Owner, X: byte(i + 1), K: k, N: n, Y: y, OwnerCert: o.Cert, Created: now}
	}
	return out, nil
}

// Combine puts the owner key back together from at least k shares of one
// splitting, and checks it's the key the owner certificate names.
func Combine(shares []Share) (*Recovered, error) {
	if len(shares) == 0 {
		return nil, errors.New("guardian: no shares")
	}
	first := shares[0]
	var xs []byte
	var ys [][]byte
	seen := map[byte]bool{}
	for _, s := range shares {
		if s.Owner != first.Owner || s.OwnerCert.Key != first.OwnerCert.Key || s.K != first.K || !s.Created.Equal(first.Created) {
			return nil, errors.New("guardian: the shares belong to different splittings")
		}
		if seen[s.X] {
			continue
		}
		seen[s.X] = true
		xs, ys = append(xs, s.X), append(ys, s.Y)
	}
	if len(xs) < first.K {
		return nil, fmt.Errorf("guardian: %d of %d shares so far", len(xs), first.K)
	}
	seed, err := combine(xs[:first.K], ys[:first.K])
	if err != nil {
		return nil, err
	}
	if len(seed) != ed25519.SeedSize && len(seed) != ed25519.SeedSize+32 {
		return nil, errors.New("guardian: the shares don't make a key")
	}
	var zkKey []byte
	if len(seed) > ed25519.SeedSize {
		zkKey = seed[ed25519.SeedSize:]
	}
	priv := ed25519.NewKeyFromSeed(seed[:ed25519.SeedSize])
	key := &cert.SigningIdentity{Private: priv, Public: priv.Public().(ed25519.PublicKey)}
	if key.PublicKeyHex() != first.OwnerCert.Key {
		return nil, errors.New("guardian: the shares don't make the owner's key")
	}
	return &Recovered{Owner: &cert.OwnerIdentity{Key: key, Cert: first.OwnerCert}, ZKKey: zkKey}, nil
}

// Code is what the recovering device shows and the owner reads out to
// guardians: 30 bits of the recovery key's hash.
func Code(recoveryKey []byte) string {
	h := sha256.Sum256(append([]byte("ratlines-recovery-code\x00"), recoveryKey...))
	s := base32.StdEncoding.EncodeToString(h[:])[:6]
	return s[:3] + "-" + s[3:]
}

// NormalizeCode accepts a code as people type it.
func NormalizeCode(c string) string {
	c = strings.ToUpper(strings.NewReplacer("-", "", " ", "").Replace(c))
	if len(c) != 6 {
		return c
	}
	return c[:3] + "-" + c[3:]
}

// NewRecoveryKey makes the recovering device's throwaway key.
func NewRecoveryKey() (*ecdh.PrivateKey, error) { return ecdh.X25519().GenerateKey(rand.Reader) }

func sealKey(shared, ephemeral, to []byte) ([]byte, error) {
	k := make([]byte, chacha20poly1305.KeySize)
	_, err := io.ReadFull(hkdf.New(sha256.New, shared, append(append([]byte{}, ephemeral...), to...), []byte("ratlines-guardian-share")), k)
	return k, err
}

// Seal encrypts a share to a recovery key: ephemeral X25519, HKDF,
// XChaCha20-Poly1305.
func Seal(s Share, to []byte) ([]byte, error) {
	pub, err := ecdh.X25519().NewPublicKey(to)
	if err != nil {
		return nil, err
	}
	eph, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	shared, err := eph.ECDH(pub)
	if err != nil {
		return nil, err
	}
	k, err := sealKey(shared, eph.PublicKey().Bytes(), to)
	if err != nil {
		return nil, err
	}
	aead, _ := chacha20poly1305.NewX(k)
	nonce := make([]byte, aead.NonceSize())
	rand.Read(nonce)
	plain, _ := json.Marshal(s)
	out := append(eph.PublicKey().Bytes(), nonce...)
	return aead.Seal(out, nonce, plain, nil), nil
}

// Open decrypts a share sealed to priv.
func Open(sealed []byte, priv *ecdh.PrivateKey) (Share, error) {
	ns := chacha20poly1305.NonceSizeX
	if len(sealed) < 32+ns+16 {
		return Share{}, errors.New("guardian: sealed share too short")
	}
	eph, err := ecdh.X25519().NewPublicKey(sealed[:32])
	if err != nil {
		return Share{}, err
	}
	shared, err := priv.ECDH(eph)
	if err != nil {
		return Share{}, err
	}
	k, err := sealKey(shared, sealed[:32], priv.PublicKey().Bytes())
	if err != nil {
		return Share{}, err
	}
	aead, _ := chacha20poly1305.NewX(k)
	plain, err := aead.Open(nil, sealed[32:32+ns], sealed[32+ns:], nil)
	if err != nil {
		return Share{}, errors.New("guardian: the share isn't sealed to this device")
	}
	var s Share
	return s, json.Unmarshal(plain, &s)
}
