package clvm

import "math/big"

// CLVM integers are big-endian two's complement byte strings. The empty atom
// is zero, and canonical encodings carry no redundant leading 0x00 or 0xff
// bytes.

// NumberFromBytes decodes a big-endian two's complement atom.
func NumberFromBytes(b []byte) *big.Int {
	n := new(big.Int).SetBytes(b)
	if len(b) > 0 && b[0]&0x80 != 0 {
		// subtract 2^(8*len)
		n.Sub(n, new(big.Int).Lsh(bigOne, uint(len(b))*8))
	}
	return n
}

// NumberToBytes returns the minimal two's complement encoding of n.
func NumberToBytes(n *big.Int) []byte {
	switch n.Sign() {
	case 0:
		return []byte{}
	case 1:
		b := n.Bytes()
		if b[0]&0x80 != 0 {
			return append([]byte{0}, b...)
		}
		return b
	}
	// negative: the smallest k with -2^(8k-1) <= n, i.e. bitlen(-n-1) < 8k
	m := new(big.Int).Neg(n)
	m.Sub(m, bigOne)
	k := m.BitLen()/8 + 1
	v := new(big.Int).Lsh(bigOne, uint(k)*8)
	v.Add(v, n)
	out := make([]byte, k)
	v.FillBytes(out)
	return out
}

// limbs is the number of magnitude bytes of n (not the signed encoding
// length). clvm_rs uses this in several cost formulas.
func limbs(n *big.Int) uint64 {
	return uint64((n.BitLen() + 7) / 8)
}

var (
	bigOne      = big.NewInt(1)
	bigMinusOne = big.NewInt(-1)
)

// floorDivMod returns floor(a/b) and a - b*floor(a/b), i.e. Python-style
// division where the remainder has the sign of the divisor. b must be
// non-zero.
func floorDivMod(a, b *big.Int) (*big.Int, *big.Int) {
	q, r := new(big.Int).QuoRem(a, b, new(big.Int))
	if r.Sign() != 0 && (r.Sign() < 0) != (b.Sign() < 0) {
		q.Sub(q, bigOne)
		r.Add(r, b)
	}
	return q, r
}
