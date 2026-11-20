// Package blindsig is RSA blind signatures with a full-domain hash: the
// signer signs a value it never sees, and can later check the signature
// without being able to tell which signing it came from. Ratlines uses
// them as anonymous tokens (SHARING.md 8b): a service checks "allowed and
// paid" without learning who.
package blindsig

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"math/big"
)

// Bits is the key size.
const Bits = 2048

// fdh hashes msg onto Z_n (MGF1 with SHA-256, reduced mod n).
func fdh(n *big.Int, msg []byte) *big.Int {
	size := (n.BitLen() + 7) / 8
	out := make([]byte, 0, size+32)
	for c := uint32(0); len(out) < size+16; c++ {
		h := sha256.New()
		h.Write([]byte("ratlines-blindsig\x00"))
		h.Write(msg)
		h.Write(binary.BigEndian.AppendUint32(nil, c))
		out = h.Sum(out)
	}
	return new(big.Int).Mod(new(big.Int).SetBytes(out), n)
}

// Blind hides msg for the signer: it returns the blinded value and the
// factor to unblind the signature with.
func Blind(pub *rsa.PublicKey, msg []byte) (blinded []byte, r *big.Int, err error) {
	n, e := pub.N, big.NewInt(int64(pub.E))
	for {
		r, err = rand.Int(rand.Reader, n)
		if err != nil {
			return nil, nil, err
		}
		if r.Sign() > 0 && new(big.Int).GCD(nil, nil, r, n).Cmp(big.NewInt(1)) == 0 {
			break
		}
	}
	m := fdh(n, msg)
	b := new(big.Int).Mul(m, new(big.Int).Exp(r, e, n))
	return b.Mod(b, n).Bytes(), r, nil
}

// Sign signs a blinded value.
func Sign(priv *rsa.PrivateKey, blinded []byte) ([]byte, error) {
	b := new(big.Int).SetBytes(blinded)
	if b.Sign() <= 0 || b.Cmp(priv.N) >= 0 {
		return nil, errors.New("blindsig: blinded value out of range")
	}
	// Decrypt computes b^d mod n (with CRT); blinding needs no padding.
	s := new(big.Int).Exp(b, priv.D, priv.N)
	return s.Bytes(), nil
}

// Unblind turns the signer's answer into a signature on msg.
func Unblind(pub *rsa.PublicKey, blindSig []byte, r *big.Int) []byte {
	n := pub.N
	s := new(big.Int).Mul(new(big.Int).SetBytes(blindSig), new(big.Int).ModInverse(r, n))
	return s.Mod(s, n).Bytes()
}

// Verify checks a signature on msg.
func Verify(pub *rsa.PublicKey, msg, sig []byte) bool {
	s := new(big.Int).SetBytes(sig)
	if s.Sign() <= 0 || s.Cmp(pub.N) >= 0 {
		return false
	}
	return new(big.Int).Exp(s, big.NewInt(int64(pub.E)), pub.N).Cmp(fdh(pub.N, msg)) == 0
}
