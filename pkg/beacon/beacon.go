// Package beacon is what a lost device sends home (SHARING.md 9b): once
// it's reported lost (or wipes itself), it destroys every network key but
// keeps a beacon key and its owner's public key, and whenever it's online
// reports where it is — sealed so only the owner key opens it.
package beacon

import (
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"math/big"
	"time"

	"golang.org/x/crypto/chacha20poly1305"
	"golang.org/x/crypto/hkdf"
)

// Report is what the device observes about where it is.
type Report struct {
	Device    string            `json:"device"`
	At        time.Time         `json:"at"`
	Hostname  string            `json:"hostname,omitempty"`
	Uptime    string            `json:"uptime,omitempty"`
	Users     []string          `json:"users,omitempty"` // logged in now
	Addrs     []string          `json:"addrs,omitempty"` // local addresses
	Gateway   string            `json:"gateway,omitempty"`
	RouterMAC string            `json:"router_mac,omitempty"`
	WiFi      []WiFi            `json:"wifi,omitempty"` // networks in reach
	Hardware  map[string]string `json:"hardware,omitempty"`
}

// WiFi is a network in reach.
type WiFi struct {
	SSID   string `json:"ssid"`
	BSSID  string `json:"bssid,omitempty"`
	Signal int    `json:"signal,omitempty"`
}

var p25519, _ = new(big.Int).SetString("7fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffed", 16)

// X25519Public is the Montgomery form of an Ed25519 public key:
// u = (1+y)/(1−y) mod p.
func X25519Public(pub ed25519.PublicKey) (*ecdh.PublicKey, error) {
	if len(pub) != ed25519.PublicKeySize {
		return nil, errors.New("beacon: not an Ed25519 key")
	}
	le := make([]byte, 32)
	copy(le, pub)
	le[31] &= 0x7f
	for i, j := 0, 31; i < j; i, j = i+1, j-1 {
		le[i], le[j] = le[j], le[i]
	}
	y := new(big.Int).SetBytes(le)
	one := big.NewInt(1)
	den := new(big.Int).Sub(one, y)
	den.Mod(den, p25519)
	if den.Sign() == 0 {
		return nil, errors.New("beacon: degenerate key")
	}
	u := new(big.Int).Add(one, y)
	u.Mul(u, new(big.Int).ModInverse(den, p25519))
	u.Mod(u, p25519)
	b := u.FillBytes(make([]byte, 32))
	for i, j := 0, 31; i < j; i, j = i+1, j-1 {
		b[i], b[j] = b[j], b[i]
	}
	return ecdh.X25519().NewPublicKey(b)
}

// X25519Private is the X25519 key of an Ed25519 key (its hashed seed).
func X25519Private(priv ed25519.PrivateKey) (*ecdh.PrivateKey, error) {
	h := sha512.Sum512(priv.Seed())
	return ecdh.X25519().NewPrivateKey(h[:32]) // clamped by X25519 itself
}

func key(shared, eph, to []byte) []byte {
	k := make([]byte, chacha20poly1305.KeySize)
	io.ReadFull(hkdf.New(sha256.New, shared, append(append([]byte{}, eph...), to...), []byte("ratlines-beacon")), k)
	return k
}

// Seal encrypts a report to the owner's Ed25519 public key.
func Seal(r Report, owner ed25519.PublicKey) ([]byte, error) {
	plain, _ := json.Marshal(r)
	return SealBytes(plain, owner)
}

// SealBytes encrypts anything to an Ed25519 public key (its X25519 form).
func SealBytes(plain []byte, owner ed25519.PublicKey) ([]byte, error) {
	to, err := X25519Public(owner)
	if err != nil {
		return nil, err
	}
	eph, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	shared, err := eph.ECDH(to)
	if err != nil {
		return nil, err
	}
	aead, _ := chacha20poly1305.NewX(key(shared, eph.PublicKey().Bytes(), to.Bytes()))
	nonce := make([]byte, aead.NonceSize())
	rand.Read(nonce)
	return aead.Seal(append(eph.PublicKey().Bytes(), nonce...), nonce, plain, nil), nil
}

// Open decrypts a report with the owner key.
func Open(sealed []byte, owner ed25519.PrivateKey) (Report, error) {
	plain, err := OpenBytes(sealed, owner)
	if err != nil {
		return Report{}, err
	}
	var r Report
	return r, json.Unmarshal(plain, &r)
}

// OpenBytes decrypts what SealBytes sealed, with the Ed25519 private key.
func OpenBytes(sealed []byte, owner ed25519.PrivateKey) ([]byte, error) {
	ns := chacha20poly1305.NonceSizeX
	if len(sealed) < 32+ns+16 {
		return nil, errors.New("beacon: too short")
	}
	priv, err := X25519Private(owner)
	if err != nil {
		return nil, err
	}
	eph, err := ecdh.X25519().NewPublicKey(sealed[:32])
	if err != nil {
		return nil, err
	}
	shared, err := priv.ECDH(eph)
	if err != nil {
		return nil, err
	}
	aead, _ := chacha20poly1305.NewX(key(shared, sealed[:32], priv.PublicKey().Bytes()))
	plain, err := aead.Open(nil, sealed[32:32+ns], sealed[32+ns:], nil)
	if err != nil {
		return nil, errors.New("beacon: not sealed to this owner key")
	}
	return plain, nil
}

// SignedMessage is what the beacon key signs: the time and the sealed report.
func SignedMessage(at int64, sealed []byte) []byte {
	m := binary.BigEndian.AppendUint64([]byte("ratlines-beacon\x00"), uint64(at))
	return append(m, sealed...)
}
