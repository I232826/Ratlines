package coown

import (
	"math/big"
	"sort"
)

// mulDiv is a*b/c, rounded to the nearest.
func mulDiv(a, b, c int64) int64 {
	n := new(big.Int).Mul(big.NewInt(a), big.NewInt(b))
	n.Add(n, big.NewInt(c/2))
	return n.Div(n, big.NewInt(c)).Int64()
}

// split divides total by weights to the cent: nothing is lost or made
// up. What rounding leaves goes to the largest remainders, then the first.
// With no weight at all it's split evenly.
func split(total int64, w []int64) []int64 {
	out := make([]int64, len(w))
	if len(w) == 0 {
		return out
	}
	var sum int64
	for _, v := range w {
		sum += v
	}
	if sum == 0 {
		w = make([]int64, len(w))
		for i := range w {
			w[i] = 1
		}
		sum = int64(len(w))
	}
	rest := make([]*big.Int, len(w))
	left := total
	for i, v := range w {
		q, r := new(big.Int).DivMod(new(big.Int).Mul(big.NewInt(total), big.NewInt(v)), big.NewInt(sum), new(big.Int))
		out[i], rest[i] = q.Int64(), r
		left -= out[i]
	}
	idx := make([]int, len(w))
	for i := range idx {
		idx[i] = i
	}
	sort.SliceStable(idx, func(a, b int) bool { return rest[idx[a]].Cmp(rest[idx[b]]) > 0 })
	for i := int64(0); i < left; i++ {
		out[idx[i]]++
	}
	return out
}
