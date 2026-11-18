package cert

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"strings"
)

// Owners: who a device belongs to, pseudonymously (SHARING.md). Not a real
// name — a username anyone can pick, and an ID that can't be faked:
//
//   - a user key's public half ("user identity"), for people who keep
//     their own key, or
//   - "login:<hash>", for devices enrolled by signing in: a keyed hash of
//     the login, stable per enrollment server but revealing nothing
//     about the account.
//
// The user number shown to people (#4821-3907) is derived from the ID.

// Owner is a device's owner as a certificate names it.
type Owner struct {
	ID   string `json:"owner,omitempty"`
	Name string `json:"owner_name,omitempty"`
}

// OwnerNumber is the short number people see for an owner ID.
func OwnerNumber(id string) string {
	if id == "" {
		return ""
	}
	sum := sha256.Sum256([]byte(id))
	n := binary.BigEndian.Uint64(sum[:8]) % 100_000_000
	return fmt.Sprintf("%04d-%04d", n/10_000, n%10_000)
}

// String is "name #1234-5678" (or just the number).
func (o Owner) String() string {
	if o.ID == "" {
		return ""
	}
	name := strings.TrimSpace(o.Name)
	if name == "" {
		return "#" + OwnerNumber(o.ID)
	}
	return name + " #" + OwnerNumber(o.ID)
}

// UserOwnerID is the owner ID for a user's own signing key.
func UserOwnerID(si *SigningIdentity) string { return "user:" + si.PublicKeyHex() }

// LoginOwnerID is the pseudonymous owner ID for a login (provider +
// subject), keyed with the enrollment server's secret.
func LoginOwnerID(secret []byte, provider, subject string) string {
	m := hmac.New(sha256.New, secret)
	m.Write([]byte(provider + "\x00" + subject))
	return "login:" + hex.EncodeToString(m.Sum(nil)[:16])
}

// ValidOwnerName checks a username: something to call someone, not an
// identity — short, printable, no line breaks.
func ValidOwnerName(name string) error {
	if len(name) > 32 {
		return fmt.Errorf("cert: username longer than 32 characters")
	}
	for _, r := range name {
		if r < 0x20 || r == 0x7f || r == '#' {
			return fmt.Errorf("cert: username can't contain control characters or '#'")
		}
	}
	return nil
}
