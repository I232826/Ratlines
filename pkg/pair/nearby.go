package pair

import (
	"bytes"
	"crypto/ecdh"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"errors"
)

// Adding a device nearby, without any code to carry over: the new machine
// announces itself on the local network with a throwaway key; one of the
// owner's devices answers with its own; both show Check of the two keys.
// The owner sees the same words and numbers on both screens and says so:
// only then does their device send the pairing code, encrypted to the new
// machine's key. Someone in between would have other keys, and another
// check.

// NearbyPort is where the owner's devices hear new machines nearby.
const NearbyPort = 4005

var (
	nearbyAnnounce = []byte("RLN1A")
	nearbyHello    = []byte("RLN1H")
	nearbyCode     = []byte("RLN1C")
)

// Announce is a new machine saying it's there.
type Announce struct {
	ID     string `json:"id"` // for this announcement
	Name   string `json:"name"`
	Key    []byte `json:"key"` // X25519, throwaway
	Mobile bool   `json:"mobile,omitempty"`
}

// Hello is one of the owner's devices answering, with its key.
type Hello struct {
	ID   string `json:"id"`
	Key  []byte `json:"key"`
	From string `json:"from"` // the device's name
}

// Sealed is the pairing code, encrypted to the new machine's key.
type Sealed struct {
	ID  string `json:"id"`
	Box []byte `json:"box"`
}

// NearbyKey is a throwaway key for one nearby pairing.
type NearbyKey struct{ k *ecdh.PrivateKey }

// NewNearbyKey makes one.
func NewNearbyKey() NearbyKey {
	k, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		panic(err)
	}
	return NearbyKey{k}
}

// Public is what's sent.
func (n NearbyKey) Public() []byte { return n.k.PublicKey().Bytes() }

// Check is what both screens show.
func (n NearbyKey) Check(theirs []byte) string { return Check(n.Public(), theirs) }

// key is what the code is encrypted with: from both keys.
func (n NearbyKey) key(theirs []byte) ([]byte, error) {
	pub, err := ecdh.X25519().NewPublicKey(theirs)
	if err != nil {
		return nil, errors.New("pair: that isn't a key")
	}
	shared, err := n.k.ECDH(pub)
	if err != nil {
		return nil, err
	}
	a, b := n.Public(), theirs
	if bytes.Compare(a, b) > 0 {
		a, b = b, a
	}
	return hkdf.Key(sha256.New, shared, append(append([]byte{}, a...), b...), "ratlines-nearby-code", 32)
}

// SealFor encrypts the pairing code to theirs.
func (n NearbyKey) SealFor(theirs []byte, code string) ([]byte, error) {
	k, err := n.key(theirs)
	if err != nil {
		return nil, err
	}
	return seal(k, []byte(code)), nil
}

// OpenFrom decrypts what SealFor made.
func (n NearbyKey) OpenFrom(theirs, box []byte) (string, error) {
	k, err := n.key(theirs)
	if err != nil {
		return "", err
	}
	plain, err := open(k, box)
	if err != nil {
		return "", errors.New("pair: that isn't for this machine")
	}
	return string(plain), nil
}

// Message is a nearby message, framed.
func Message(kind string, v any) []byte {
	raw, _ := json.Marshal(v)
	prefix := map[string][]byte{"announce": nearbyAnnounce, "hello": nearbyHello, "code": nearbyCode}[kind]
	return append(append([]byte{}, prefix...), raw...)
}

// ReadMessage is its kind and its body (raw JSON), or "".
func ReadMessage(b []byte) (string, []byte) {
	for kind, p := range map[string][]byte{"announce": nearbyAnnounce, "hello": nearbyHello, "code": nearbyCode} {
		if bytes.HasPrefix(b, p) {
			return kind, b[len(p):]
		}
	}
	return "", nil
}
