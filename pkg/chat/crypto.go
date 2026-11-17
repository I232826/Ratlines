package chat

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"io"

	"golang.org/x/crypto/chacha20poly1305"
	"golang.org/x/crypto/curve25519"
	"golang.org/x/crypto/hkdf"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

// Room encryption.
//
// Every room has symmetric keys (one per epoch). A message is sealed with
// XChaCha20-Poly1305 under the room's current key, with the room, message
// ID, author and timestamp as associated data, so a ciphertext can't be
// replayed into another room or passed off as someone else's message.
//
// Keys are handed to members by wrapping them to each member's WireGuard
// public key (X25519) — the key their owner-signed certificate binds to
// them. A wrap is age-style: a fresh ephemeral X25519 key, HKDF over the
// shared secret and both public keys, and an AEAD seal of the room key.
// Only the device holding the matching WireGuard private key can unwrap.

// RoomKey is a room's symmetric key for one epoch.
type RoomKey [chacha20poly1305.KeySize]byte

// NewRoomKey returns a random room key.
func NewRoomKey() (RoomKey, error) {
	var k RoomKey
	_, err := io.ReadFull(rand.Reader, k[:])
	return k, err
}

const wrapInfo = "ratlines-room-key-v1"

// WrapKey seals k so only the holder of recipient's private key can open it.
func WrapKey(k RoomKey, recipient wgtypes.Key) (string, error) {
	eph, err := wgtypes.GeneratePrivateKey()
	if err != nil {
		return "", err
	}
	ephPub := eph.PublicKey()
	shared, err := curve25519.X25519(eph[:], recipient[:])
	if err != nil {
		return "", err
	}
	aead, err := wrapAEAD(shared, ephPub, recipient)
	if err != nil {
		return "", err
	}
	// A fresh ephemeral key means a fresh wrapping key, so a zero nonce is safe.
	sealed := aead.Seal(nil, make([]byte, aead.NonceSize()), k[:], nil)
	return base64.StdEncoding.EncodeToString(append(ephPub[:], sealed...)), nil
}

// UnwrapKey opens a wrap made for self.
func UnwrapKey(wrapped string, self wgtypes.Key) (RoomKey, error) {
	var k RoomKey
	raw, err := base64.StdEncoding.DecodeString(wrapped)
	if err != nil || len(raw) != wgtypes.KeyLen+len(k)+chacha20poly1305.Overhead {
		return k, errors.New("chat: malformed key wrap")
	}
	var ephPub wgtypes.Key
	copy(ephPub[:], raw[:wgtypes.KeyLen])
	shared, err := curve25519.X25519(self[:], ephPub[:])
	if err != nil {
		return k, err
	}
	aead, err := wrapAEAD(shared, ephPub, self.PublicKey())
	if err != nil {
		return k, err
	}
	plain, err := aead.Open(nil, make([]byte, aead.NonceSize()), raw[wgtypes.KeyLen:], nil)
	if err != nil {
		return k, errors.New("chat: key wrap isn't for this device")
	}
	copy(k[:], plain)
	return k, nil
}

func wrapAEAD(shared []byte, ephPub, recipient wgtypes.Key) (interface {
	Seal(dst, nonce, plaintext, ad []byte) []byte
	Open(dst, nonce, ciphertext, ad []byte) ([]byte, error)
	NonceSize() int
}, error) {
	salt := append(append([]byte{}, ephPub[:]...), recipient[:]...)
	key := make([]byte, chacha20poly1305.KeySize)
	if _, err := io.ReadFull(hkdf.New(sha256.New, shared, salt, []byte(wrapInfo)), key); err != nil {
		return nil, err
	}
	return chacha20poly1305.New(key)
}

// messageAD binds a ciphertext to its message.
func messageAD(op Op) []byte {
	return []byte(fmt.Sprintf("ratlines-msg-v1\x00%s\x00%s\x00%s\x00%d\x00%s", op.Room, op.ID, op.Author, op.At, op.KeyID))
}

// SealMessage encrypts body for op (whose Room, ID, Author, At and KeyID
// must already be set) and stores it in op.Cipher.
func SealMessage(op *Op, k RoomKey, body string) error {
	aead, err := chacha20poly1305.NewX(k[:])
	if err != nil {
		return err
	}
	nonce := make([]byte, aead.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return err
	}
	op.Cipher = base64.StdEncoding.EncodeToString(aead.Seal(nonce, nonce, []byte(body), messageAD(*op)))
	op.Body = ""
	return nil
}

// OpenMessage decrypts op.Cipher with k.
func OpenMessage(op Op, k RoomKey) (string, error) {
	raw, err := base64.StdEncoding.DecodeString(op.Cipher)
	if err != nil || len(raw) < chacha20poly1305.NonceSizeX {
		return "", errors.New("chat: malformed ciphertext")
	}
	aead, err := chacha20poly1305.NewX(k[:])
	if err != nil {
		return "", err
	}
	plain, err := aead.Open(nil, raw[:chacha20poly1305.NonceSizeX], raw[chacha20poly1305.NonceSizeX:], messageAD(op))
	if err != nil {
		return "", errors.New("chat: can't decrypt (wrong key or tampered)")
	}
	return string(plain), nil
}
