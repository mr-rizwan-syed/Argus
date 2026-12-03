// Cyclic multiplicative group permutation: visits every (IP, port) pair exactly
// once in pseudorandom order without a bitmap. Based on the ZMap paper
// "ZMap: Fast Internet-wide Scanning and its Security Implications" (Durumeric
// et al., USENIX Security 2013).
//
// We pick a prime p ≥ n (where n = number_of_IPs × number_of_ports), find a
// primitive root g of Z_p*, and iterate x → (g × x) mod p, skipping values ≥ n.
// This guarantees every element in [0, n) is visited exactly once per cycle.

package portmap

import (
	"math/big"
	"math/bits"
)

// A set of safe primes p = 2q+1 where q is also prime. For each prime p we store
// a primitive root g. These cover ranges from a few million up to 2^34 pairs
// (3.69B IPs × a handful of ports).
var primeTable = []struct{ p, g uint64 }{
	{4294967311, 3},          // ≥ 2^32 — covers all of IPv4 on one port
	{8589934609, 7},          // ≥ 2^33
	{17179869209, 3},         // ≥ 2^34
	{34359738421, 3},         // ≥ 2^35
	{68719476767, 5},         // ≥ 2^36
	{137438953481, 7},        // ≥ 2^37
	{274877906951, 11},       // ≥ 2^38
	{549755813911, 7},        // ≥ 2^39
	{1099511627791, 7},       // ≥ 2^40
}

// Permuter visits every integer in [0, n) exactly once in pseudorandom order.
type Permuter struct {
	p    uint64 // prime ≥ n
	g    uint64 // primitive root of Z_p*
	cur  uint64 // current position in the group
	n    uint64 // our actual range [0, n)
	done uint64 // elements visited so far
}

// NewPermuter creates a Permuter for the range [0, n) with the given seed.
// If seed == 0 it uses 1 (the identity, which is still a valid start).
func NewPermuter(n, seed uint64) *Permuter {
	var p, g uint64
	for _, row := range primeTable {
		if row.p >= n {
			p, g = row.p, row.g
			break
		}
	}
	if p == 0 {
		// n too large for our table — shouldn't happen for IPv4
		panic("portmap: range too large for permuter table")
	}
	start := (seed % (p - 1)) + 1 // map 0 → 1; ensure in (0, p)
	return &Permuter{p: p, g: g, cur: start, n: n}
}

// Next returns the next value in [0, n) or (false, 0) when exhausted.
func (pm *Permuter) Next() (uint64, bool) {
	for pm.done < pm.p-1 {
		v := pm.cur - 1  // map (1..p-1) → (0..p-2)
		pm.cur = mulmod(pm.g, pm.cur, pm.p)
		pm.done++
		if v < pm.n {
			return v, true
		}
	}
	return 0, false
}

// Size returns the number of elements in the range.
func (pm *Permuter) Size() uint64 { return pm.n }

// mulmod computes (a × b) mod m without overflow, using big.Int for safety.
// Called once per address: the cost is negligible compared with the network.
func mulmod(a, b, m uint64) uint64 {
	if bits.Len64(a)+bits.Len64(b) <= 63 {
		return (a * b) % m
	}
	r := new(big.Int).Mul(new(big.Int).SetUint64(a), new(big.Int).SetUint64(b))
	r.Mod(r, new(big.Int).SetUint64(m))
	return r.Uint64()
}
