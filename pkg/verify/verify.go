// Package verify is verification and co-ownership (SHARING.md 9a).
//
// A verifier — a person or group the network trusts — checks someone in
// real life and signs, with their owner key, that an owner key belongs to
// a real, known person. The network sees only who verified whom. The real
// name and address are encrypted with a key K split in two: K_v stays on
// the verifier's device, K_c is sealed to the verified person. Neither
// opens the record alone. Co-owners of shared hardware hand each other
// their K_c when they sign a co-ownership agreement, so the verifier and
// a wronged co-owner together — and only together — can open it.
package verify

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"golang.org/x/crypto/chacha20poly1305"

	"github.com/I232826/ratlines/pkg/cert"
)

// Statement is what a verifier signs: subject's owner key is a real, known
// person.
type Statement struct {
	Subject     string `json:"subject"`      // owner ID
	SubjectKey  string `json:"subject_key"`  // the owner key verified
	Verifier    string `json:"verifier"`     // owner ID
	VerifierKey string `json:"verifier_key"` // owner key that signs
	At          int64  `json:"at"`
	How         string `json:"how,omitempty"` // e.g. "ID card, in person"
	Sig         string `json:"sig,omitempty"`
}

func (s Statement) message() []byte {
	c := s
	c.Sig = ""
	raw, _ := json.Marshal(c)
	return append([]byte("ratlines-verification\x00"), raw...)
}

// Sign signs the statement with the verifier's owner key.
func (s *Statement) Sign(k *cert.SigningIdentity) {
	s.VerifierKey = k.PublicKeyHex()
	s.Sig = hex.EncodeToString(ed25519.Sign(k.Private, s.message()))
}

// Check verifies the signature.
func (s Statement) Check() error {
	k, err := cert.ParsePublicKey(s.VerifierKey)
	sig, _ := hex.DecodeString(s.Sig)
	if err != nil || !ed25519.Verify(k, s.message(), sig) {
		return errors.New("verify: the verification's signature is invalid")
	}
	return nil
}

// Record is what the verifier saw: kept encrypted.
type Record struct {
	RealName string    `json:"real_name"`
	Address  string    `json:"address"`
	Checked  string    `json:"checked,omitempty"` // what was checked
	At       time.Time `json:"at"`
}

// Escrow is a record encrypted with K = K_v ⊕ K_c.
type Escrow struct {
	Sealed []byte // the record, encrypted with K
	KV     []byte // the verifier keeps it
	KC     []byte // the verified person keeps it (sealed to their key)
}

// SealRecord encrypts r with a fresh K and splits K.
func SealRecord(r Record) (Escrow, error) {
	k := make([]byte, 32)
	kv := make([]byte, 32)
	rand.Read(k)
	rand.Read(kv)
	kc := make([]byte, 32)
	for i := range k {
		kc[i] = k[i] ^ kv[i]
	}
	plain, _ := json.Marshal(r)
	aead, _ := chacha20poly1305.NewX(k)
	nonce := make([]byte, aead.NonceSize())
	rand.Read(nonce)
	return Escrow{Sealed: aead.Seal(nonce, nonce, plain, nil), KV: kv, KC: kc}, nil
}

// OpenRecord opens a sealed record with both halves of its key.
func OpenRecord(sealed, kv, kc []byte) (Record, error) {
	if len(kv) != 32 || len(kc) != 32 {
		return Record{}, errors.New("verify: both halves of the key are needed")
	}
	k := make([]byte, 32)
	for i := range k {
		k[i] = kv[i] ^ kc[i]
	}
	aead, _ := chacha20poly1305.NewX(k)
	ns := aead.NonceSize()
	if len(sealed) < ns {
		return Record{}, errors.New("verify: short record")
	}
	plain, err := aead.Open(nil, sealed[:ns], sealed[ns:], nil)
	if err != nil {
		return Record{}, errors.New("verify: these halves don't open this record")
	}
	var r Record
	return r, json.Unmarshal(plain, &r)
}

// --- co-ownership

// Member is one co-owner.
type Member struct {
	Owner string `json:"owner"`
	Name  string `json:"name"` // their username in the network
	Share string `json:"share,omitempty"`
}

// Agreement is a co-ownership agreement over shared hardware.
type Agreement struct {
	ID       string    `json:"id"`
	Title    string    `json:"title"`
	Hardware string    `json:"hardware"` // what is owned together
	Value    string    `json:"value,omitempty"`
	Members  []Member  `json:"members"`
	Terms    string    `json:"terms"` // generated text, signed by everyone
	Created  time.Time `json:"created"`
}

// Message is what each member signs.
func (a Agreement) Message() []byte {
	raw, _ := json.Marshal(a)
	return append([]byte("ratlines-agreement\x00"), raw...)
}

// Terms writes the agreement's text: in Germany a GbR (civil-law
// partnership, §§ 705 ff. BGB); everywhere plainly worded.
func Terms(title, hardware, value string, members []Member) string {
	t := fmt.Sprintf("Co-ownership agreement: %s\n\n", title)
	t += "The undersigned own the following together, as a civil-law partnership " +
		"(Gesellschaft bürgerlichen Rechts, §§ 705 ff. BGB, where German law applies):\n\n  " + hardware + "\n"
	if value != "" {
		t += "\nValue at the start: " + value + "\n"
	}
	t += "\nShares:\n"
	for _, m := range members {
		share := m.Share
		if share == "" {
			share = fmt.Sprintf("1/%d", len(members))
		}
		t += fmt.Sprintf("  - %s: %s\n", m.Name, share)
	}
	t += `
1. Each member may use the hardware as the group's bookings in Ratlines say.
2. Running costs are split as the hardware's upkeep statement shows.
3. Nobody sells, lends out or moves the hardware without every member's consent.
4. A member who leaves is paid their share at the then current value, or
   the hardware is sold and the proceeds split by shares.
5. Each member's identity was verified by a verifier the network trusts.
   If a member breaks this agreement, the verifier and a harmed member
   together may open that member's verified identity (name and address)
   to the harmed member; the network sees that this happened.
6. Members sign with their Ratlines identity; the real names below are
   visible to the members only.
`
	return t
}
