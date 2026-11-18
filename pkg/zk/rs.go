// Package zk is a cloud that knows nothing (SHARING.md, building block 4):
// files are encrypted on the device, erasure-coded k-of-n, and the pieces
// spread over members' storage nodes. Nodes see only opaque, content-
// addressed pieces; the list of files is itself encrypted. Nodes are
// challenged to prove they still hold their pieces, and lost pieces are
// rebuilt from the others.
package zk

import (
	"errors"
	"fmt"
)

// Reed-Solomon over GF(2^8) with a systematic Cauchy matrix: the first k
// shards are the data itself, the m parity shards are combinations of it,
// and any k of the k+m shards give the data back.

var gfExp [512]byte
var gfLog [256]byte

func init() {
	x := 1
	for i := 0; i < 255; i++ {
		gfExp[i] = byte(x)
		gfLog[x] = byte(i)
		x <<= 1
		if x&0x100 != 0 {
			x ^= 0x11d
		}
	}
	for i := 255; i < 512; i++ {
		gfExp[i] = gfExp[i-255]
	}
}

func gfMul(a, b byte) byte {
	if a == 0 || b == 0 {
		return 0
	}
	return gfExp[int(gfLog[a])+int(gfLog[b])]
}

func gfInv(a byte) byte {
	if a == 0 {
		panic("zk: inverse of zero")
	}
	return gfExp[255-int(gfLog[a])]
}

// row is the coding row of shard i (identity for data, Cauchy for parity).
func row(i, k int) []byte {
	r := make([]byte, k)
	if i < k {
		r[i] = 1
		return r
	}
	x := byte(i) // parity rows: x = k..k+m-1, never equal to a y
	for j := 0; j < k; j++ {
		r[j] = gfInv(x ^ byte(j))
	}
	return r
}

// Encode returns m parity shards for k equal-length data shards.
func Encode(data [][]byte, m int) ([][]byte, error) {
	k := len(data)
	if k == 0 || m < 0 || k+m > 255 {
		return nil, errors.New("zk: need 1..255 shards")
	}
	n := len(data[0])
	for _, d := range data {
		if len(d) != n {
			return nil, errors.New("zk: shards differ in length")
		}
	}
	out := make([][]byte, m)
	for p := 0; p < m; p++ {
		r := row(k+p, k)
		sh := make([]byte, n)
		for j, d := range data {
			c := r[j]
			for b := 0; b < n; b++ {
				sh[b] ^= gfMul(c, d[b])
			}
		}
		out[p] = sh
	}
	return out, nil
}

// Reconstruct fills in the missing (nil) entries of shards (k data, then
// parity) from any k present ones.
func Reconstruct(shards [][]byte, k int) error {
	var have []int
	n := -1
	for i, s := range shards {
		if s != nil {
			if n >= 0 && len(s) != n {
				return errors.New("zk: shards differ in length")
			}
			n = len(s)
			if len(have) < k {
				have = append(have, i)
			}
		}
	}
	if len(have) < k {
		return fmt.Errorf("zk: only %d of the %d pieces needed are left", len(have), k)
	}
	// Matrix of the present rows; invert it to get the data back.
	mat := make([][]byte, k)
	for r, i := range have {
		mat[r] = row(i, k)
	}
	inv, err := invert(mat)
	if err != nil {
		return err
	}
	data := make([][]byte, k)
	for j := 0; j < k; j++ {
		if shards[j] != nil {
			data[j] = shards[j]
			continue
		}
		d := make([]byte, n)
		for r, i := range have {
			c := inv[j][r]
			src := shards[i]
			for b := 0; b < n; b++ {
				d[b] ^= gfMul(c, src[b])
			}
		}
		data[j] = d
	}
	copy(shards, data)
	parity, err := Encode(data, len(shards)-k)
	if err != nil {
		return err
	}
	for p := range parity {
		if shards[k+p] == nil {
			shards[k+p] = parity[p]
		}
	}
	return nil
}

func invert(m [][]byte) ([][]byte, error) {
	k := len(m)
	a := make([][]byte, k)
	for i := range m {
		a[i] = make([]byte, 2*k)
		copy(a[i], m[i])
		a[i][k+i] = 1
	}
	for c := 0; c < k; c++ {
		p := c
		for p < k && a[p][c] == 0 {
			p++
		}
		if p == k {
			return nil, errors.New("zk: singular matrix")
		}
		a[c], a[p] = a[p], a[c]
		iv := gfInv(a[c][c])
		for j := range a[c] {
			a[c][j] = gfMul(a[c][j], iv)
		}
		for r := 0; r < k; r++ {
			if r != c && a[r][c] != 0 {
				f := a[r][c]
				for j := range a[r] {
					a[r][j] ^= gfMul(f, a[c][j])
				}
			}
		}
	}
	out := make([][]byte, k)
	for i := range a {
		out[i] = a[i][k:]
	}
	return out, nil
}
