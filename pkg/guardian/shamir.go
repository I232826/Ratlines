package guardian

import (
	"crypto/rand"
	"errors"
	"fmt"
)

// Shamir's secret sharing over GF(2^8), byte by byte: each byte of the
// secret is the constant term of its own random polynomial of degree
// k-1, and share x holds every polynomial evaluated at x. Any k shares
// determine the polynomials (and so the secret); k-1 shares are
// consistent with every possible secret, so they reveal nothing.

// gfMul multiplies in GF(2^8) with the AES polynomial x^8+x^4+x^3+x+1,
// in constant time (no branches or table lookups on secret data).
func gfMul(a, b byte) byte {
	var p byte
	for i := 0; i < 8; i++ {
		p ^= a & -(b & 1)
		hi := a >> 7
		a = a<<1 ^ 0x1b&-hi
		b >>= 1
	}
	return p
}

// gfInv is a^254 = a^-1 (and 0 for 0), by square-and-multiply.
func gfInv(a byte) byte {
	r := byte(1)
	base := a
	for e := 254; e > 0; e >>= 1 {
		if e&1 == 1 {
			r = gfMul(r, base)
		}
		base = gfMul(base, base)
	}
	return r
}

// split cuts secret into n shares, any k of which recover it. Share i
// (0-based) is the polynomials evaluated at x = i+1.
func split(secret []byte, k, n int) ([][]byte, error) {
	if k < 2 || n < k || n > 255 {
		return nil, fmt.Errorf("shares: need 2 <= k <= n <= 255, got %d of %d", k, n)
	}
	shares := make([][]byte, n)
	for i := range shares {
		shares[i] = make([]byte, len(secret))
	}
	coef := make([]byte, k)
	for j, s := range secret {
		coef[0] = s
		if _, err := rand.Read(coef[1:]); err != nil {
			return nil, err
		}
		for i := 0; i < n; i++ {
			x := byte(i + 1)
			// Horner's rule.
			var y byte
			for c := k - 1; c >= 0; c-- {
				y = gfMul(y, x) ^ coef[c]
			}
			shares[i][j] = y
		}
	}
	clear(coef)
	return shares, nil
}

// combine recovers the secret from shares at distinct points xs by
// Lagrange interpolation at x = 0.
func combine(xs []byte, ys [][]byte) ([]byte, error) {
	if len(xs) != len(ys) || len(xs) < 2 {
		return nil, errors.New("shares: need at least two")
	}
	size := len(ys[0])
	for i, y := range ys {
		if len(y) != size {
			return nil, errors.New("shares: they aren't all the same length")
		}
		if xs[i] == 0 {
			return nil, errors.New("shares: bad share number")
		}
		for j := 0; j < i; j++ {
			if xs[j] == xs[i] {
				return nil, fmt.Errorf("shares: share %d given twice", xs[i])
			}
		}
	}
	// Basis weights l_i(0) = prod_{j != i} x_j / (x_j - x_i); in GF(2^8)
	// subtraction is XOR.
	w := make([]byte, len(xs))
	for i := range xs {
		num, den := byte(1), byte(1)
		for j := range xs {
			if j != i {
				num = gfMul(num, xs[j])
				den = gfMul(den, xs[j]^xs[i])
			}
		}
		w[i] = gfMul(num, gfInv(den))
	}
	out := make([]byte, size)
	for b := 0; b < size; b++ {
		var v byte
		for i := range ys {
			v ^= gfMul(w[i], ys[i][b])
		}
		out[b] = v
	}
	return out, nil
}
