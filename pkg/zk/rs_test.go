package zk

import (
	"bytes"
	"math/rand"
	"testing"
)

func TestReedSolomonAnyKOfN(t *testing.T) {
	r := rand.New(rand.NewSource(1))
	for _, km := range [][2]int{{1, 1}, {3, 2}, {4, 4}, {10, 4}} {
		k, m := km[0], km[1]
		data := make([][]byte, k)
		for i := range data {
			data[i] = make([]byte, 1000)
			r.Read(data[i])
		}
		parity, err := Encode(data, m)
		if err != nil {
			t.Fatal(err)
		}
		all := append(append([][]byte{}, data...), parity...)
		// Every way of losing m shards (sampled).
		for trial := 0; trial < 50; trial++ {
			sh := make([][]byte, len(all))
			copy(sh, all)
			for _, i := range r.Perm(k + m)[:m] {
				sh[i] = nil
			}
			if err := Reconstruct(sh, k); err != nil {
				t.Fatalf("k=%d m=%d: %v", k, m, err)
			}
			for i := range all {
				if !bytes.Equal(sh[i], all[i]) {
					t.Fatalf("k=%d m=%d: shard %d differs", k, m, i)
				}
			}
		}
		sh := make([][]byte, len(all))
		copy(sh, all)
		for _, i := range r.Perm(k + m)[:m+1] {
			sh[i] = nil
		}
		if Reconstruct(sh, k) == nil {
			t.Fatalf("k=%d m=%d: rebuilt from too few", k, m)
		}
	}
}
