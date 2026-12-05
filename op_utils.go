package clvm

import (
	"fmt"
	"math/big"
)

// Cost is a CLVM execution cost.
type Cost = uint64

// Reduction is the result of running a program or an operator: its cost and
// the resulting node.
type Reduction struct {
	Cost Cost
	Node NodePtr
}

const mallocCostPerByte Cost = 10

func checkCost(cost, maxCost Cost) error {
	if cost > maxCost {
		return ErrCostExceeded
	}
	return nil
}

// matchArgs fills out with the elements of the list args, which must have
// exactly len(out) elements. Like clvm_rs, the list terminator is not checked.
func matchArgs(a *Allocator, args NodePtr, out []NodePtr) bool {
	n := 0
	for f, r, ok := a.Next(args); ok; f, r, ok = a.Next(r) {
		if n == len(out) {
			return false
		}
		out[n] = f
		n++
	}
	return n == len(out)
}

func getArgs(a *Allocator, args NodePtr, out []NodePtr, name string) error {
	if !matchArgs(a, args, out) {
		return errOpArg(args, fmt.Sprintf("%s takes exactly %d argument(s)", name, len(out)))
	}
	return nil
}

// getVarargs fills out with up to len(out) list elements and returns how many
// there were.
func getVarargs(a *Allocator, args NodePtr, out []NodePtr, name string) (int, error) {
	n := 0
	for f, r, ok := a.Next(args); ok; f, r, ok = a.Next(r) {
		if n == len(out) {
			return 0, errOpArg(args, fmt.Sprintf("%s takes no more than %d arguments", name, len(out)))
		}
		out[n] = f
		n++
	}
	return n, nil
}

func nilp(a *Allocator, n NodePtr) bool {
	return n.IsAtom() && a.AtomLen(n) == 0
}

func first(a *Allocator, n NodePtr) (NodePtr, error) {
	f, _, ok := a.Pair(n)
	if !ok {
		return Nil, errOpArg(n, "first of non-cons")
	}
	return f, nil
}

func rest(a *Allocator, n NodePtr) (NodePtr, error) {
	_, r, ok := a.Pair(n)
	if !ok {
		return Nil, errOpArg(n, "rest of non-cons")
	}
	return r, nil
}

func atomLenArg(a *Allocator, n NodePtr, opName string) (int, error) {
	if n.IsPair() {
		return 0, errOpArg(n, opName+" requires an atom")
	}
	return a.AtomLen(n), nil
}

func atomArg(a *Allocator, n NodePtr, opName string) ([]byte, error) {
	if n.IsPair() {
		return nil, errOpArg(n, opName+" used on list")
	}
	return a.Atom(n), nil
}

// intAtom decodes an integer argument, returning its value and atom length.
func intAtom(a *Allocator, n NodePtr, opName string) (*big.Int, int, error) {
	if n.IsPair() {
		return nil, 0, errOpArg(n, "Requires Int Argument: "+opName)
	}
	return a.Number(n), a.AtomLen(n), nil
}

// uintAtom decodes a non-negative integer of at most size bytes.
func uintAtom(a *Allocator, n NodePtr, size int, opName string, flags Flags) (uint64, error) {
	switch n.Type() {
	case Pair:
		return 0, errOpArg(n, "Requires Int Argument: "+opName)
	case SmallAtom:
		return uint64(n.index()), nil
	}
	buf := a.Atom(n)
	if len(buf) == 0 {
		return 0, nil
	}
	if buf[0]&0x80 != 0 {
		return 0, errOpArg(n, opName+" requires positive int arg")
	}
	if flags.Has(CanonicalInts) {
		if buf[0] == 0 {
			if len(buf) < 2 || buf[1]&0x80 == 0 {
				return 0, errOpArg(n, fmt.Sprintf("%s requires u%d arg with no leading zeros", opName, size*8))
			}
			buf = buf[1:]
		}
	} else {
		for len(buf) > 0 && buf[0] == 0 {
			buf = buf[1:]
		}
	}
	if len(buf) > size {
		return 0, errOpArg(n, fmt.Sprintf("%s requires u%d arg (with no leading zeros)", opName, size*8))
	}
	var ret uint64
	for _, b := range buf {
		ret = ret<<8 | uint64(b)
	}
	return ret, nil
}

// u32FromBytes decodes up to 4 bytes, optionally sign-extending.
func u32FromBytes(buf []byte, signed bool) (uint32, bool) {
	if len(buf) == 0 {
		return 0, true
	}
	if len(buf) > 4 {
		return 0, false
	}
	var ret uint32
	if signed && buf[0]&0x80 != 0 {
		ret = 0xffffffff
	}
	for _, b := range buf {
		ret = ret<<8 | uint32(b)
	}
	return ret, true
}

func i32Atom(a *Allocator, n NodePtr, opName string) (int32, error) {
	switch n.Type() {
	case Pair:
		return 0, errOpArg(n, opName+" requires int32 args (with no leading zeros)")
	case SmallAtom:
		return int32(n.index()), nil
	}
	v, ok := u32FromBytes(a.Atom(n), true)
	if !ok {
		return 0, errOpArg(n, opName+" requires int32 args (with no leading zeros)")
	}
	return int32(v), nil
}

func newAtomAndCost(a *Allocator, cost Cost, buf []byte) (Reduction, error) {
	n, err := a.NewAtom(buf)
	if err != nil {
		return Reduction{}, err
	}
	return Reduction{cost + Cost(len(buf))*mallocCostPerByte, n}, nil
}

// mallocCost adds the allocation cost of the atom n.
func mallocCost(a *Allocator, cost Cost, n NodePtr) Reduction {
	return Reduction{cost + Cost(a.AtomLen(n))*mallocCostPerByte, n}
}

func newNumberAndCost(a *Allocator, cost Cost, v *big.Int) (Reduction, error) {
	n, err := a.NewNumber(v)
	if err != nil {
		return Reduction{}, err
	}
	return mallocCost(a, cost, n), nil
}

// groupOrder is the order r of the BLS12-381 G1/G2 subgroups.
var groupOrder, _ = new(big.Int).SetString("73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000001", 16)

// modGroupOrder reduces n into [0, r).
func modGroupOrder(n *big.Int) *big.Int {
	return new(big.Int).Mod(n, groupOrder) // Euclidean: always non-negative
}
