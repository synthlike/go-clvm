package clvm

// An atom used as a program is a path into the environment tree: reading the
// bits from least to most significant, 0 selects the first and 1 the rest of
// the current pair. The most significant set bit is a sentinel that ends the
// walk; 1 is the whole environment and 0 (or empty) is nil.

const (
	traverseBaseCost        Cost = 40
	traverseCostPerZeroByte Cost = 4
	traverseCostPerBit      Cost = 4
)

// msbMask returns a byte with only the most significant set bit of b.
func msbMask(b byte) byte {
	v := uint32(b | b>>1)
	v |= v >> 2
	v |= v >> 4
	return byte((v + 1) >> 1)
}

func firstNonZero(buf []byte) int {
	c := 0
	for c < len(buf) && buf[c] == 0 {
		c++
	}
	return c
}

// traversePath follows the path encoded in nodeIndex starting at args.
func traversePath(a *Allocator, nodeIndex []byte, args NodePtr) (Reduction, error) {
	argList := args
	firstBitByte := firstNonZero(nodeIndex)
	cost := traverseBaseCost + Cost(firstBitByte)*traverseCostPerZeroByte + traverseCostPerBit
	if firstBitByte >= len(nodeIndex) {
		return Reduction{cost, Nil}, nil
	}
	lastBitmask := msbMask(nodeIndex[firstBitByte])
	byteIdx := len(nodeIndex) - 1
	bitmask := byte(0x01)
	for byteIdx > firstBitByte || bitmask < lastBitmask {
		left, right, ok := a.Pair(argList)
		if !ok {
			return Reduction{}, ErrPathIntoAtom
		}
		if nodeIndex[byteIdx]&bitmask != 0 {
			argList = right
		} else {
			argList = left
		}
		if bitmask == 0x80 {
			bitmask = 0x01
			byteIdx--
		} else {
			bitmask <<= 1
		}
		cost += traverseCostPerBit
	}
	return Reduction{cost, argList}, nil
}

// traversePathFast handles canonical small-atom paths; its cost matches
// traversePath on the canonical encoding.
func traversePathFast(a *Allocator, nodeIndex uint32, args NodePtr) (Reduction, error) {
	if nodeIndex == 0 {
		return Reduction{traverseBaseCost + traverseCostPerBit, Nil}, nil
	}
	argList := args
	cost := traverseBaseCost + traverseCostPerBit
	var numBits Cost
	for nodeIndex != 1 {
		left, right, ok := a.Pair(argList)
		if !ok {
			return Reduction{}, ErrPathIntoAtom
		}
		if nodeIndex&1 != 0 {
			argList = right
		} else {
			argList = left
		}
		nodeIndex >>= 1
		numBits++
	}
	cost += numBits * traverseCostPerBit
	// a positive value whose top bit is set needs a leading zero byte
	if numBits == 7 || numBits == 15 || numBits == 23 || numBits == 31 {
		cost += traverseCostPerZeroByte
	}
	return Reduction{cost, argList}, nil
}
