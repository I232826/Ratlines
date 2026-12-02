package update

import (
	"bytes"
	"crypto/sha256"
	"crypto/sha512"
	_ "embed"
	"encoding/base64"
	"errors"
	"strings"

	"golang.org/x/crypto/ssh"
)

// Releases are signed with a key only the author holds, not with anything
// GitHub keeps: who takes over the account there still can't have a
// machine run their program. The signature is OpenSSH's own (ssh-keygen -Y
// sign -n ratlines-release), over SHA256SUMS.

//go:embed release.pub
var releasePub []byte

// Namespace is what a release's signature is for (and nothing else is).
const Namespace = "ratlines-release"

// ErrNoKey: this build was made without the author's public key.
var ErrNoKey = errors.New("this build doesn't know the key releases are signed with: update it by hand once")

// ErrSignature: not signed with the author's key.
var ErrSignature = errors.New("the release isn't signed with the key this build knows: not installed")

// ReleaseKey is the key releases are signed with.
func ReleaseKey() (ssh.PublicKey, error) {
	if len(bytes.TrimSpace(releasePub)) == 0 {
		return nil, ErrNoKey
	}
	k, _, _, _, err := ssh.ParseAuthorizedKey(releasePub)
	return k, err
}

// VerifySSH checks an armored OpenSSH signature of msg by key.
func VerifySSH(key ssh.PublicKey, namespace string, msg, armored []byte) error {
	const begin, end = "-----BEGIN SSH SIGNATURE-----", "-----END SSH SIGNATURE-----"
	_, rest, ok := strings.Cut(string(armored), begin)
	body, _, ok2 := strings.Cut(rest, end)
	if !ok || !ok2 {
		return ErrSignature
	}
	raw, err := base64.StdEncoding.DecodeString(strings.Join(strings.Fields(body), ""))
	if err != nil || !bytes.HasPrefix(raw, []byte("SSHSIG")) {
		return ErrSignature
	}
	var sig struct {
		Version   uint32
		PublicKey []byte
		Namespace string
		Reserved  string
		Hash      string
		Signature []byte
	}
	if ssh.Unmarshal(raw[6:], &sig) != nil || sig.Version != 1 || sig.Namespace != namespace ||
		!bytes.Equal(sig.PublicKey, key.Marshal()) {
		return ErrSignature
	}
	var sum []byte
	switch sig.Hash {
	case "sha512":
		h := sha512.Sum512(msg)
		sum = h[:]
	case "sha256":
		h := sha256.Sum256(msg)
		sum = h[:]
	default:
		return ErrSignature
	}
	var s ssh.Signature
	if ssh.Unmarshal(sig.Signature, &s) != nil {
		return ErrSignature
	}
	signed := append([]byte("SSHSIG"), ssh.Marshal(struct {
		Namespace, Reserved, Hash string
		Sum                       []byte
	}{sig.Namespace, sig.Reserved, sig.Hash, sum})...)
	if key.Verify(signed, &s) != nil {
		return ErrSignature
	}
	return nil
}
