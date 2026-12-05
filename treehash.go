package clvm

import (
	"crypto/sha256"

	"golang.org/x/crypto/sha3"
)

const (
	keccak256BaseCost       Cost = 50
	keccak256CostPerArg     Cost = 160
	keccak256CostPerByte    Cost = 2
	newKeccak256BaseCost    Cost = 2350
	newKeccak256CostPerArg  Cost = 100
	newKeccak256CostPerByte Cost = 10

	sha256TreeBaseCost       Cost = 270
	sha256TreePairCost       Cost = 460
	sha256TreeCostPerByte    Cost = 2
	newSha256TreeCostPerByte Cost = 6
)

// OpKeccak256 implements (keccak256 atoms...), the legacy (pre-SHA-3
// padding) Keccak-256 used by Ethereum.
func OpKeccak256(a *Allocator, input NodePtr, maxCost Cost, flags Flags) (Reduction, error) {
	base, perArg, perByte := keccak256BaseCost, keccak256CostPerArg, keccak256CostPerByte
	if flags.Has(NewCostModel) {
		base, perArg, perByte = newKeccak256BaseCost, newKeccak256CostPerArg, newKeccak256CostPerByte
	}
	cost := base
	h := sha3.NewLegacyKeccak256()
	for arg, r, ok := a.Next(input); ok; arg, r, ok = a.Next(r) {
		cost += perArg
		blob, err := atomArg(a, arg, "keccak256")
		if err != nil {
			return Reduction{}, err
		}
		cost += Cost(len(blob)) * perByte
		if err := checkCost(cost, maxCost); err != nil {
			return Reduction{}, err
		}
		h.Write(blob)
	}
	return newAtomAndCost(a, cost, h.Sum(nil))
}

func treeHashAtom(b []byte) [32]byte {
	h := sha256.New()
	h.Write([]byte{1})
	h.Write(b)
	var out [32]byte
	h.Sum(out[:0])
	return out
}

func treeHashPair(first, rest *[32]byte) [32]byte {
	h := sha256.New()
	h.Write([]byte{2})
	h.Write(first[:])
	h.Write(rest[:])
	var out [32]byte
	h.Sum(out[:0])
	return out
}

// treeHashCosted computes the sha256 tree hash of n, charging sha256tree
// operator costs against maxCost. Like clvm_rs it does not memoize: every
// visit to a shared subtree is charged.
func treeHashCosted(a *Allocator, n NodePtr, maxCost Cost, flags Flags) ([32]byte, Cost, error) {
	perByte := sha256TreeCostPerByte
	if flags.Has(NewCostModel) {
		perByte = newSha256TreeCostPerByte
	}
	cost := sha256TreeBaseCost
	const consOp = NodePtr(0xffffffff) // never a valid NodePtr (type 63)
	ops := []NodePtr{n}
	var hashes [][32]byte
	for len(ops) > 0 {
		op := ops[len(ops)-1]
		ops = ops[:len(ops)-1]
		if op == consOp {
			f := hashes[len(hashes)-1]
			r := hashes[len(hashes)-2]
			hashes = hashes[:len(hashes)-2]
			hashes = append(hashes, treeHashPair(&f, &r))
			continue
		}
		if left, right, ok := a.Pair(op); ok {
			cost += sha256TreePairCost
			if err := checkCost(cost, maxCost); err != nil {
				return [32]byte{}, 0, err
			}
			ops = append(ops, consOp, left, right)
			continue
		}
		b := a.Atom(op)
		cost += Cost(len(b)+1) * perByte // +1 for the prefix byte
		if err := checkCost(cost, maxCost); err != nil {
			return [32]byte{}, 0, err
		}
		hashes = append(hashes, treeHashAtom(b))
	}
	return hashes[0], cost, nil
}

// TreeHash returns the sha256 tree hash of n: sha256(1 || atom) for atoms
// and sha256(2 || hash(first) || hash(rest)) for pairs. Shared subtrees are
// hashed once, so trees with heavy structure sharing stay cheap.
func TreeHash(a *Allocator, n NodePtr) [32]byte {
	c := &nodeCache{hashes: map[NodePtr][32]byte{}, lengths: map[NodePtr]uint64{}}
	c.compute(a, n)
	return c.hashes[n]
}

// OpSha256Tree implements (sha256tree x).
func OpSha256Tree(a *Allocator, input NodePtr, maxCost Cost, flags Flags) (Reduction, error) {
	var args [1]NodePtr
	if err := getArgs(a, input, args[:], "sha256tree"); err != nil {
		return Reduction{}, err
	}
	h, cost, err := treeHashCosted(a, args[0], maxCost, flags)
	if err != nil {
		return Reduction{}, err
	}
	cost += mallocCostPerByte * 32
	if err := checkCost(cost, maxCost); err != nil {
		return Reduction{}, err
	}
	n, err := a.NewAtom(h[:])
	if err != nil {
		return Reduction{}, err
	}
	return Reduction{cost, n}, nil
}
