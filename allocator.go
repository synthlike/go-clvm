package clvm

import (
	"bytes"
	"math"
	"math/big"
)

const (
	maxNumAtoms     = 62_500_000
	maxNumPairs     = 62_500_000
	nodePtrIdxBits  = 26
	nodePtrIdxMask  = (1 << nodePtrIdxBits) - 1
	defaultHeapSize = math.MaxUint32
)

// ObjectType is the kind of object a NodePtr refers to.
type ObjectType uint8

const (
	// SmallAtom is a non-negative integer below 2^26 stored inside the NodePtr.
	SmallAtom ObjectType = 0
	// Bytes is an atom stored on the allocator heap.
	Bytes ObjectType = 1
	// Pair is a cons box.
	Pair ObjectType = 2
)

// NodePtr is a handle to an atom or pair owned by an Allocator. The zero value
// is Nil. A NodePtr is only meaningful together with the Allocator that
// created it.
type NodePtr uint32

// Nil is the empty atom (also the integer 0 and the empty list).
const Nil NodePtr = 0

func newNodePtr(t ObjectType, idx uint32) NodePtr {
	return NodePtr(uint32(t)<<nodePtrIdxBits | idx)
}

// Type returns the kind of object n refers to.
func (n NodePtr) Type() ObjectType { return ObjectType(uint32(n) >> nodePtrIdxBits) }

func (n NodePtr) index() uint32 { return uint32(n) & nodePtrIdxMask }

// IsPair reports whether n is a pair.
func (n NodePtr) IsPair() bool { return n.Type() == Pair }

// IsAtom reports whether n is an atom.
func (n NodePtr) IsAtom() bool { return n.Type() != Pair }

type atomBuf struct{ start, end uint32 }

type intPair struct{ first, rest NodePtr }

// Allocator owns every atom and pair created while running a program. Atoms
// are immutable; the heap only grows, except when a checkpoint is restored.
//
// The "ghost" counters track allocations that were optimized away (small
// atoms stored inside NodePtr, atoms shared by substr, pairs simulated by the
// back-reference deserializer). They keep the atom, pair and heap limits
// identical to an implementation that allocates everything, which matters for
// consensus.
type Allocator struct {
	u8    []byte
	pairs []intPair
	atoms []atomBuf

	heapLimit int

	ghostAtoms int
	ghostPairs int
	ghostHeap  int

	peakAtomCount int
	peakPairCount int

	validatedG1 map[[48]byte]struct{}
	validatedG2 map[[96]byte]struct{}
}

// NewAllocator returns an allocator with the maximum (4 GiB) heap limit.
func NewAllocator() *Allocator { return NewLimitedAllocator(defaultHeapSize) }

// NewLimitedAllocator returns an allocator whose heap may not grow beyond
// heapLimit bytes.
func NewLimitedAllocator(heapLimit int) *Allocator {
	if heapLimit < 0 {
		panic("clvm: negative heap limit")
	}
	if heapLimit > defaultHeapSize {
		panic("clvm: heap limit above 4 GiB")
	}
	return &Allocator{
		u8:        make([]byte, 0, min(heapLimit, 4096)),
		pairs:     make([]intPair, 0, 256),
		atoms:     make([]atomBuf, 0, 256),
		heapLimit: heapLimit,
		// behave as if nil() and one() had been allocated, like older versions
		ghostAtoms:    2,
		peakAtomCount: 2,
		ghostHeap:     1,
	}
}

// Checkpoint records allocator state so it can later be restored, freeing
// everything allocated since.
type Checkpoint struct {
	inner                             TransparentCheckpoint
	ghostAtoms, ghostPairs, ghostHeap int
}

// TransparentCheckpoint is like Checkpoint, but restoring it frees memory
// without changing the atom, pair and heap counters.
type TransparentCheckpoint struct {
	u8s, pairs, atoms int
}

// Checkpoint captures the current state.
func (a *Allocator) Checkpoint() Checkpoint {
	return Checkpoint{
		inner:      a.TransparentCheckpoint(),
		ghostAtoms: a.ghostAtoms,
		ghostPairs: a.ghostPairs,
		ghostHeap:  a.ghostHeap,
	}
}

// RestoreCheckpoint frees everything allocated since cp was taken and resets
// the counters. NodePtrs created after cp become invalid.
func (a *Allocator) RestoreCheckpoint(cp *Checkpoint) {
	a.RestoreTransparentCheckpoint(&cp.inner)
	a.ghostAtoms = cp.ghostAtoms
	a.ghostPairs = cp.ghostPairs
	a.ghostHeap = cp.ghostHeap
}

// TransparentCheckpoint captures the current state without counters.
func (a *Allocator) TransparentCheckpoint() TransparentCheckpoint {
	return TransparentCheckpoint{u8s: len(a.u8), pairs: len(a.pairs), atoms: len(a.atoms)}
}

// RestoreTransparentCheckpoint frees everything allocated since cp was taken,
// while still counting those allocations against the limits.
func (a *Allocator) RestoreTransparentCheckpoint(cp *TransparentCheckpoint) {
	if len(a.u8) < cp.u8s || len(a.pairs) < cp.pairs || len(a.atoms) < cp.atoms {
		panic("clvm: restoring a checkpoint that was already rolled back")
	}
	a.ghostHeap += len(a.u8) - cp.u8s
	a.ghostPairs += len(a.pairs) - cp.pairs
	a.ghostAtoms += len(a.atoms) - cp.atoms
	a.u8 = a.u8[:cp.u8s]
	a.pairs = a.pairs[:cp.pairs]
	a.atoms = a.atoms[:cp.atoms]
}

// fitsInSmallAtom returns the value of v if it is the canonical encoding of an
// integer in [0, 2^26).
func fitsInSmallAtom(v []byte) (uint32, bool) {
	if len(v) > 0 && (len(v) > 4 ||
		(len(v) == 1 && v[0] == 0) ||
		v[0]&0x80 != 0 ||
		(v[0] == 0 && v[1]&0x80 == 0) ||
		(len(v) == 4 && v[0] > 0x03)) {
		return 0, false
	}
	var ret uint32
	for _, b := range v {
		ret = ret<<8 | uint32(b)
	}
	return ret, true
}

// lenForValue is the canonical atom length of a non-negative uint32.
func lenForValue(val uint32) int {
	switch {
	case val == 0:
		return 0
	case val < 0x80:
		return 1
	case val < 0x8000:
		return 2
	case val < 0x800000:
		return 3
	case val < 0x80000000:
		return 4
	default:
		return 5
	}
}

func smallAtomBytes(val uint32) []byte {
	l := lenForValue(val)
	buf := []byte{0, byte(val >> 24), byte(val >> 16), byte(val >> 8), byte(val)}
	return buf[5-l:]
}

func (a *Allocator) checkAtomLimit() error {
	if len(a.atoms)+a.ghostAtoms == maxNumAtoms {
		return ErrTooManyAtoms
	}
	return nil
}

func (a *Allocator) updatePeakAtomCount() {
	if c := a.AtomCount(); c > a.peakAtomCount {
		a.peakAtomCount = c
	}
}

func (a *Allocator) updatePeakPairCount() {
	if c := a.PairCount(); c > a.peakPairCount {
		a.peakPairCount = c
	}
}

// NewAtom allocates an atom holding a copy of v.
func (a *Allocator) NewAtom(v []byte) (NodePtr, error) {
	start := len(a.u8)
	if start+a.ghostHeap+len(v) > a.heapLimit {
		return Nil, ErrOutOfMemory
	}
	idx := len(a.atoms)
	if err := a.checkAtomLimit(); err != nil {
		return Nil, err
	}
	if val, ok := fitsInSmallAtom(v); ok {
		a.ghostAtoms++
		a.updatePeakAtomCount()
		a.ghostHeap += len(v)
		return newNodePtr(SmallAtom, val), nil
	}
	a.u8 = append(a.u8, v...)
	a.atoms = append(a.atoms, atomBuf{uint32(start), uint32(len(a.u8))})
	a.updatePeakAtomCount()
	return newNodePtr(Bytes, uint32(idx)), nil
}

// NewSmallNumber allocates the integer v, which must be below 2^26.
func (a *Allocator) NewSmallNumber(v uint32) (NodePtr, error) {
	if v > nodePtrIdxMask {
		panic("clvm: NewSmallNumber value out of range")
	}
	l := lenForValue(v)
	if len(a.u8)+a.ghostHeap+l > a.heapLimit {
		return Nil, ErrOutOfMemory
	}
	if err := a.checkAtomLimit(); err != nil {
		return Nil, err
	}
	a.ghostAtoms++
	a.updatePeakAtomCount()
	a.ghostHeap += l
	return newNodePtr(SmallAtom, v), nil
}

// NewNumber allocates the canonical encoding of n.
func (a *Allocator) NewNumber(n *big.Int) (NodePtr, error) {
	if n.Sign() >= 0 && n.BitLen() <= nodePtrIdxBits {
		return a.NewSmallNumber(uint32(n.Uint64()))
	}
	return a.NewAtom(NumberToBytes(n))
}

// NewInt64 allocates the canonical encoding of v.
func (a *Allocator) NewInt64(v int64) (NodePtr, error) {
	return a.NewNumber(big.NewInt(v))
}

// NewPair allocates the cons box (first . rest).
func (a *Allocator) NewPair(first, rest NodePtr) (NodePtr, error) {
	idx := len(a.pairs)
	if idx >= maxNumPairs-a.ghostPairs {
		return Nil, ErrTooManyPairs
	}
	a.pairs = append(a.pairs, intPair{first, rest})
	a.updatePeakPairCount()
	return newNodePtr(Pair, uint32(idx)), nil
}

// AddGhostPair counts amount pairs against the limit without allocating them.
func (a *Allocator) AddGhostPair(amount int) error {
	if maxNumPairs-a.ghostPairs-len(a.pairs) < amount {
		return ErrTooManyPairs
	}
	a.ghostPairs += amount
	a.updatePeakPairCount()
	return nil
}

// RemoveGhostPair undoes AddGhostPair when the simulated pairs are created.
func (a *Allocator) RemoveGhostPair(amount int) error {
	if a.ghostPairs < amount {
		return errInternal(Nil, "ghost pair accounting error")
	}
	a.ghostPairs -= amount
	return nil
}

// AddGhostAtom counts amount atoms against the limit without allocating them.
func (a *Allocator) AddGhostAtom(amount int) error {
	if maxNumAtoms-a.ghostAtoms-len(a.atoms) < amount {
		return ErrTooManyAtoms
	}
	a.ghostAtoms += amount
	a.updatePeakAtomCount()
	return nil
}

// NewSubstr allocates the atom node[start:end]. For heap atoms the bytes are
// shared, not copied.
func (a *Allocator) NewSubstr(node NodePtr, start, end uint32) (NodePtr, error) {
	if err := a.checkAtomLimit(); err != nil {
		return Nil, err
	}
	boundsCheck := func(length uint32) error {
		switch {
		case start > length:
			return errAllocArg(node, "substr start out of bounds")
		case end > length:
			return errAllocArg(node, "substr end out of bounds")
		case end < start:
			return errAllocArg(node, "substr invalid bounds")
		}
		return nil
	}
	switch node.Type() {
	case Pair:
		return Nil, errInternal(node, "substr expected atom, got pair")
	case Bytes:
		ab := a.atoms[node.index()]
		if err := boundsCheck(ab.end - ab.start); err != nil {
			return Nil, err
		}
		idx := len(a.atoms)
		a.atoms = append(a.atoms, atomBuf{ab.start + start, ab.start + end})
		a.updatePeakAtomCount()
		return newNodePtr(Bytes, uint32(idx)), nil
	default:
		buf := smallAtomBytes(node.index())
		if err := boundsCheck(uint32(len(buf))); err != nil {
			return Nil, err
		}
		sub := buf[start:end]
		if v, ok := fitsInSmallAtom(sub); ok {
			a.ghostAtoms++
			a.updatePeakAtomCount()
			return newNodePtr(SmallAtom, v), nil
		}
		s := len(a.u8)
		if s+a.ghostHeap+len(sub) > a.heapLimit {
			return Nil, ErrOutOfMemory
		}
		a.u8 = append(a.u8, sub...)
		idx := len(a.atoms)
		a.atoms = append(a.atoms, atomBuf{uint32(s), uint32(len(a.u8))})
		a.updatePeakAtomCount()
		return newNodePtr(Bytes, uint32(idx)), nil
	}
}

// NewConcat allocates the concatenation of nodes, whose atom lengths must
// add up to newSize.
func (a *Allocator) NewConcat(newSize int, nodes []NodePtr) (NodePtr, error) {
	if newSize < 0 {
		return Nil, errInternal(Nil, "concat passed invalid new_size")
	}
	if err := a.checkAtomLimit(); err != nil {
		return Nil, err
	}
	start := len(a.u8)
	if start+a.ghostHeap+newSize > a.heapLimit {
		return Nil, ErrOutOfMemory
	}
	if len(nodes) == 0 {
		if newSize != 0 {
			return Nil, errInternal(Nil, "concat passed invalid new_size")
		}
		a.ghostAtoms++
		a.updatePeakAtomCount()
		return Nil, nil
	}
	if len(nodes) == 1 {
		if nodes[0].IsPair() {
			return Nil, errInternal(nodes[0], "concat expected atom, got pair")
		}
		if a.AtomLen(nodes[0]) != newSize {
			return Nil, errInternal(Nil, "concat passed invalid new_size")
		}
		a.ghostHeap += newSize
		a.ghostAtoms++
		a.updatePeakAtomCount()
		return nodes[0], nil
	}
	counter := 0
	for _, n := range nodes {
		switch n.Type() {
		case Pair:
			a.u8 = a.u8[:start]
			return Nil, errInternal(n, "concat expected atom, got pair")
		case Bytes:
			ab := a.atoms[n.index()]
			l := int(ab.end - ab.start)
			if counter+l > newSize {
				a.u8 = a.u8[:start]
				return Nil, errInternal(n, "concat passed invalid new_size")
			}
			a.u8 = append(a.u8, a.u8[ab.start:ab.end]...)
			counter += l
		default:
			b := smallAtomBytes(n.index())
			if counter+len(b) > newSize {
				a.u8 = a.u8[:start]
				return Nil, errInternal(n, "concat passed invalid new_size")
			}
			a.u8 = append(a.u8, b...)
			counter += len(b)
		}
	}
	if counter != newSize {
		a.u8 = a.u8[:start]
		return Nil, errInternal(Nil, "concat passed invalid new_size")
	}
	idx := len(a.atoms)
	a.atoms = append(a.atoms, atomBuf{uint32(start), uint32(len(a.u8))})
	a.updatePeakAtomCount()
	return newNodePtr(Bytes, uint32(idx)), nil
}

// Atom returns the bytes of an atom. The slice must not be modified. It
// panics if n is a pair.
func (a *Allocator) Atom(n NodePtr) []byte {
	switch n.Type() {
	case Bytes:
		ab := a.atoms[n.index()]
		return a.u8[ab.start:ab.end:ab.end]
	case SmallAtom:
		return smallAtomBytes(n.index())
	}
	panic("clvm: expected atom, got pair")
}

// AtomLen returns the length of an atom. It panics if n is a pair.
func (a *Allocator) AtomLen(n NodePtr) int {
	switch n.Type() {
	case Bytes:
		ab := a.atoms[n.index()]
		return int(ab.end - ab.start)
	case SmallAtom:
		return lenForValue(n.index())
	}
	panic("clvm: expected atom, got pair")
}

// AtomEq compares two atoms by value. It panics if either is a pair.
func (a *Allocator) AtomEq(lhs, rhs NodePtr) bool {
	if lhs.IsPair() || rhs.IsPair() {
		panic("clvm: AtomEq called on pair")
	}
	if lhs.Type() == SmallAtom && rhs.Type() == SmallAtom {
		return lhs == rhs
	}
	return bytes.Equal(a.Atom(lhs), a.Atom(rhs))
}

// SmallNumber returns the value of n if it is an atom canonically encoding an
// integer in [0, 2^26).
func (a *Allocator) SmallNumber(n NodePtr) (uint32, bool) {
	switch n.Type() {
	case SmallAtom:
		return n.index(), true
	case Bytes:
		return fitsInSmallAtom(a.Atom(n))
	}
	return 0, false
}

// Number decodes an atom as a two's complement integer. It panics if n is a
// pair.
func (a *Allocator) Number(n NodePtr) *big.Int {
	if n.Type() == SmallAtom {
		return new(big.Int).SetUint64(uint64(n.index()))
	}
	return NumberFromBytes(a.Atom(n))
}

// Pair returns the children of a pair; ok is false for atoms.
func (a *Allocator) Pair(n NodePtr) (first, rest NodePtr, ok bool) {
	if n.Type() != Pair {
		return Nil, Nil, false
	}
	p := a.pairs[n.index()]
	return p.first, p.rest, true
}

// Next is Pair under a name that reads well when walking lists:
//
//	for f, r, ok := a.Next(l); ok; f, r, ok = a.Next(r) { ... }
func (a *Allocator) Next(n NodePtr) (first, rest NodePtr, ok bool) { return a.Pair(n) }

// One returns the atom 1.
func (a *Allocator) One() NodePtr { return newNodePtr(SmallAtom, 1) }

// AtomCount is the number of atoms counted against the limit.
func (a *Allocator) AtomCount() int { return len(a.atoms) + a.ghostAtoms }

// PairCount is the number of pairs counted against the limit.
func (a *Allocator) PairCount() int { return len(a.pairs) + a.ghostPairs }

// HeapSize is the number of heap bytes counted against the limit.
func (a *Allocator) HeapSize() int { return len(a.u8) + a.ghostHeap }

// PeakAtomCount is the highest AtomCount seen, including across restores.
func (a *Allocator) PeakAtomCount() int { return a.peakAtomCount }

// PeakPairCount is the highest PairCount seen, including across restores.
func (a *Allocator) PeakPairCount() int { return a.peakPairCount }

// AllocatedHeapSize is the number of heap bytes physically in use.
func (a *Allocator) AllocatedHeapSize() int { return len(a.u8) }

func (a *Allocator) clearValidationCaches() {
	a.validatedG1 = nil
	a.validatedG2 = nil
}
