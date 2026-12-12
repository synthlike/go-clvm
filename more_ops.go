package clvm

import (
	"bytes"
	"crypto/sha256"
	"fmt"
	"math/big"
)

const (
	arithBaseCost       Cost = 99
	arithCostPerArg     Cost = 320
	arithCostPerByte    Cost = 3
	newArithCostPerArg  Cost = 500
	newArithCostPerByte Cost = 4

	logBaseCost    Cost = 100
	logCostPerArg  Cost = 264
	logCostPerByte Cost = 3

	lognotBaseCost    Cost = 331
	lognotCostPerByte Cost = 3

	mulBaseCost                    Cost = 92
	mulCostPerOp                   Cost = 885
	mulLinearCostPerByte           Cost = 6
	mulSquareCostPerByteDivider    Cost = 128
	newMulBaseCost                 Cost = 2000
	newMulSquareCostPerByteDivider Cost = 16

	grBaseCost       Cost = 498
	grCostPerByte    Cost = 2
	newGrBaseCost    Cost = 1000
	newGrCostPerByte Cost = 4

	grsBaseCost    Cost = 117
	grsCostPerByte Cost = 1

	strlenBaseCost    Cost = 173
	strlenCostPerByte Cost = 1

	concatBaseCost    Cost = 142
	concatCostPerArg  Cost = 135
	concatCostPerByte Cost = 3

	divmodBaseCost    Cost = 1116
	divmodCostPerByte Cost = 6

	divBaseCost    Cost = 988
	divCostPerByte Cost = 4

	newDivBaseCost                 Cost = 1000
	newDivLinearCostPerByte        Cost = 50
	newDivSquareCostPerByteDivider Cost = 10

	sha256BaseCost       Cost = 87
	sha256CostPerArg     Cost = 134
	sha256CostPerByte    Cost = 2
	newSha256BaseCost    Cost = 1000
	newSha256CostPerArg  Cost = 160
	newSha256CostPerByte Cost = 6

	ashiftBaseCost    Cost = 596
	ashiftCostPerByte Cost = 3

	lshiftBaseCost    Cost = 277
	lshiftCostPerByte Cost = 3

	boolBaseCost   Cost = 200
	boolCostPerArg Cost = 300

	newSubstrCost Cost = 2000

	// coinid is discounted by 153 relative to an equivalent sha256 call
	coinidCost    Cost = sha256BaseCost + sha256CostPerArg*3 + sha256CostPerByte*(32+32+8) - 153
	newCoinidCost Cost = newSha256BaseCost + newSha256CostPerArg*3 + newSha256CostPerByte*(32+32+8) - 153

	modpowBaseCost              Cost = 17000
	modpowCostPerByteBaseValue  Cost = 38
	modpowCostPerByteExponent   Cost = 3
	modpowCostPerByteMod        Cost = 21
	newModpowPerIterationCost   Cost = 4000
	newModpowExponentMultiplier Cost = 8
	newModpowCostPerByte        Cost = 20
)

// checked arithmetic helpers: overflow is reported as cost exceeded, like
// clvm_rs's checked_* calls.
func addC(a, b Cost) (Cost, error) {
	if a+b < a {
		return 0, ErrCostExceeded
	}
	return a + b, nil
}

func mulC(a, b Cost) (Cost, error) {
	if a != 0 && (a*b)/a != b {
		return 0, ErrCostExceeded
	}
	return a * b, nil
}

func newDivCost(l0, l1 int) (Cost, error) {
	cost := newDivBaseCost + Cost(l0+l1)*newDivLinearCostPerByte
	sq, err := mulC(Cost(l0), Cost(l1))
	if err != nil {
		return 0, err
	}
	return cost + sq/newDivSquareCostPerByteDivider, nil
}

func modpowCost(bsize, esize, msize int, newModel bool) (Cost, error) {
	cost := modpowBaseCost
	b, e, m := Cost(bsize), Cost(esize), Cost(msize)
	if !newModel {
		t, err := mulC(b, modpowCostPerByteBaseValue)
		if err != nil {
			return 0, err
		}
		if cost, err = addC(cost, t); err != nil {
			return 0, err
		}
		e2, err := mulC(e, e)
		if err != nil {
			return 0, err
		}
		if t, err = mulC(e2, modpowCostPerByteExponent); err != nil {
			return 0, err
		}
		if cost, err = addC(cost, t); err != nil {
			return 0, err
		}
		m2, err := mulC(m, m)
		if err != nil {
			return 0, err
		}
		if t, err = mulC(m2, modpowCostPerByteMod); err != nil {
			return 0, err
		}
		return addC(cost, t)
	}
	t, err := mulC(b+m, newModpowCostPerByte)
	if err != nil {
		return 0, err
	}
	if cost, err = addC(cost, t); err != nil {
		return 0, err
	}
	m2, err := mulC(m, m)
	if err != nil {
		return 0, err
	}
	m2, err = addC(m2, newModpowPerIterationCost)
	if err != nil {
		return 0, err
	}
	em, err := mulC(e, newModpowExponentMultiplier)
	if err != nil {
		return 0, err
	}
	if t, err = mulC(em, m2); err != nil {
		return 0, err
	}
	if cost, err = addC(cost, t); err != nil {
		return 0, err
	}
	if t, err = mulC(b, m); err != nil {
		return 0, err
	}
	return addC(cost, t)
}

// OpUnknown gives unknown operators (in lenient mode) a well-defined cost
// derived from the opcode bytes:
//
//	| multiplier (up to 4 bytes) | 2-bit cost function | 6 ignored bits |
//
// The cost function selects constant (0), add-like (1), mul-like (2) or
// concat-like (3) costing, multiplied by (multiplier + 1). Opcodes starting
// with 0xffff are reserved.
func OpUnknown(a *Allocator, o NodePtr, args NodePtr, maxCost Cost, flags Flags) (Reduction, error) {
	op := a.Atom(o)
	if len(op) == 0 || (len(op) >= 2 && op[0] == 0xff && op[1] == 0xff) {
		return Reduction{}, errNode(KindReserved, o)
	}
	costFunction := (op[len(op)-1] & 0b11000000) >> 6
	mult32, ok := u32FromBytes(op[:len(op)-1], false)
	if !ok {
		return Reduction{}, errNode(KindInvalid, o)
	}
	multiplier := uint64(mult32)
	newModel := flags.Has(NewCostModel)

	var cost Cost
	var err error
	switch costFunction {
	case 0:
		cost = 1
	case 1:
		perArg, perByte := arithCostPerArg, arithCostPerByte
		if newModel {
			perArg, perByte = newArithCostPerArg, newArithCostPerByte
		}
		cost = arithBaseCost
		accSize := 0
		for arg, r, ok := a.Next(args); ok; arg, r, ok = a.Next(r) {
			l, err := atomLenArg(a, arg, "unknown op")
			if err != nil {
				return Reduction{}, err
			}
			if newModel {
				accSize = max(accSize, l)
				if cost, err = addC(cost, perArg); err != nil {
					return Reduction{}, err
				}
				t, err := mulC(Cost(accSize), perByte)
				if err != nil {
					return Reduction{}, err
				}
				if cost, err = addC(cost, t); err != nil {
					return Reduction{}, err
				}
			} else {
				cost += perArg + Cost(l)*perByte
			}
			if err := checkCost(cost, maxCost); err != nil {
				return Reduction{}, err
			}
		}
	case 2:
		cost = mulBaseCost
		div := mulSquareCostPerByteDivider
		if newModel {
			cost, div = newMulBaseCost, newMulSquareCostPerByteDivider
		}
		firstIter := true
		var l0 uint64
		for arg, r, ok := a.Next(args); ok; arg, r, ok = a.Next(r) {
			li, err := atomLenArg(a, arg, "unknown op")
			if err != nil {
				return Reduction{}, err
			}
			l := uint64(li)
			if firstIter {
				l0 = l
				if newModel {
					t, err := mulC(l0, mulLinearCostPerByte)
					if err != nil {
						return Reduction{}, err
					}
					if cost, err = addC(cost, t); err != nil {
						return Reduction{}, err
					}
					if err := checkCost(cost, maxCost); err != nil {
						return Reduction{}, err
					}
				}
				firstIter = false
				continue
			}
			if newModel {
				if cost, err = addC(cost, mulCostPerOp); err != nil {
					return Reduction{}, err
				}
				s, err := addC(l0, l)
				if err != nil {
					return Reduction{}, err
				}
				t, err := mulC(s, mulLinearCostPerByte)
				if err != nil {
					return Reduction{}, err
				}
				if cost, err = addC(cost, t); err != nil {
					return Reduction{}, err
				}
				sq, err := mulC(l0, l)
				if err != nil {
					return Reduction{}, err
				}
				if cost, err = addC(cost, sq/div); err != nil {
					return Reduction{}, err
				}
			} else {
				cost += mulCostPerOp + (l0+l)*mulLinearCostPerByte + (l0*l)/div
			}
			l0 += l
			if err := checkCost(cost, maxCost); err != nil {
				return Reduction{}, err
			}
		}
	case 3:
		cost = concatBaseCost
		for arg, r, ok := a.Next(args); ok; arg, r, ok = a.Next(r) {
			l, err := atomLenArg(a, arg, "unknown op")
			if err != nil {
				return Reduction{}, err
			}
			cost += concatCostPerArg + concatCostPerByte*Cost(l)
			if err := checkCost(cost, maxCost); err != nil {
				return Reduction{}, err
			}
		}
	}

	if err := checkCost(cost, maxCost); err != nil {
		return Reduction{}, err
	}
	if newModel {
		if cost, err = mulC(cost, multiplier+1); err != nil {
			return Reduction{}, err
		}
	} else {
		cost *= multiplier + 1 // wraps, like clvm_rs's wrapping_mul
	}
	if cost > 0xffffffff {
		return Reduction{}, errNode(KindInvalid, o)
	}
	return Reduction{cost, Nil}, nil
}

// OpSha256 implements (sha256 atoms...).
func OpSha256(a *Allocator, input NodePtr, maxCost Cost, flags Flags) (Reduction, error) {
	base, perArg, perByte := sha256BaseCost, sha256CostPerArg, sha256CostPerByte
	if flags.Has(NewCostModel) {
		base, perArg, perByte = newSha256BaseCost, newSha256CostPerArg, newSha256CostPerByte
	}
	cost := base
	h := sha256.New()
	for arg, r, ok := a.Next(input); ok; arg, r, ok = a.Next(r) {
		cost += perArg
		blob, err := atomArg(a, arg, "sha256")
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

// arithCosts returns (perArg, perByte) for + and -.
func arithCosts(flags Flags) (Cost, Cost) {
	if flags.Has(NewCostModel) {
		return newArithCostPerArg, newArithCostPerByte
	}
	return arithCostPerArg, arithCostPerByte
}

// addOrSubtract implements + (sub=false) and - (sub=true). In the new cost
// model the per-byte charge uses max(accumulator magnitude bytes, atom
// length).
func addOrSubtract(a *Allocator, input NodePtr, maxCost Cost, flags Flags, sub bool) (Reduction, error) {
	newModel := flags.Has(NewCostModel)
	perArg, perByte := arithCosts(flags)
	name := "+"
	if sub {
		name = "-"
	}
	cost := arithBaseCost
	acc := new(big.Int)
	isFirst := true
	for arg, r, ok := a.Next(input); ok; arg, r, ok = a.Next(r) {
		cost += perArg
		if sub {
			if err := checkCost(cost, maxCost); err != nil {
				return Reduction{}, err
			}
		}
		if arg.IsPair() {
			return Reduction{}, errOpArg(arg, "Requires Int Argument: "+name)
		}
		l := uint64(a.AtomLen(arg))
		if newModel {
			cost += max(limbs(acc), l) * perByte
		} else {
			cost += l * perByte
		}
		if err := checkCost(cost, maxCost); err != nil {
			return Reduction{}, err
		}
		v := a.Number(arg)
		if sub && !isFirst {
			acc.Sub(acc, v)
		} else {
			acc.Add(acc, v)
		}
		isFirst = false
	}
	return newNumberAndCost(a, cost, acc)
}

// OpAdd implements (+ ints...).
func OpAdd(a *Allocator, input NodePtr, maxCost Cost, flags Flags) (Reduction, error) {
	return addOrSubtract(a, input, maxCost, flags, false)
}

// OpSubtract implements (- first ints...).
func OpSubtract(a *Allocator, input NodePtr, maxCost Cost, flags Flags) (Reduction, error) {
	return addOrSubtract(a, input, maxCost, flags, true)
}

// OpMultiply implements (* ints...).
func OpMultiply(a *Allocator, input NodePtr, maxCost Cost, flags Flags) (Reduction, error) {
	newModel := flags.Has(NewCostModel)
	limits := flags.Has(Limits) && !newModel
	cost, div := mulBaseCost, mulSquareCostPerByteDivider
	if newModel {
		cost, div = newMulBaseCost, newMulSquareCostPerByteDivider
	}
	total := big.NewInt(1)
	var l0 uint64
	firstIter := true
	for arg, r, ok := a.Next(input); ok; arg, r, ok = a.Next(r) {
		if firstIter {
			v, l, err := intAtom(a, arg, "*")
			if err != nil {
				return Reduction{}, err
			}
			total, l0 = v, uint64(l)
			if limits && l0 > 256 {
				return Reduction{}, errOpArg(arg, "*")
			}
			if newModel {
				cost += l0 * mulLinearCostPerByte
				if err := checkCost(cost, maxCost); err != nil {
					return Reduction{}, err
				}
			}
			firstIter = false
			continue
		}
		cost += mulCostPerOp
		if arg.IsPair() {
			return Reduction{}, errOpArg(arg, "Requires Int Argument: *")
		}
		l1 := uint64(a.AtomLen(arg))
		if limits && l1 > 256 {
			return Reduction{}, errOpArg(arg, "*")
		}
		cost += (l0 + l1) * mulLinearCostPerByte
		cost += (l0 * l1) / div
		if err := checkCost(cost, maxCost); err != nil {
			return Reduction{}, err
		}
		total.Mul(total, a.Number(arg))
		l0 = limbs(total)
		if limits && l0 > 1024 {
			return Reduction{}, errOpArg(arg, "*")
		}
	}
	return newNumberAndCost(a, cost, total)
}

// divArgs parses and validates the operands shared by /, divmod and %.
func divArgs(a *Allocator, input NodePtr, flags Flags, name string) (*big.Int, *big.Int, int, int, error) {
	var args [2]NodePtr
	if err := getArgs(a, input, args[:], name); err != nil {
		return nil, nil, 0, 0, err
	}
	a0, l0, err := intAtom(a, args[0], name)
	if err != nil {
		return nil, nil, 0, 0, err
	}
	a1, l1, err := intAtom(a, args[1], name)
	if err != nil {
		return nil, nil, 0, 0, err
	}
	newModel := flags.Has(NewCostModel)
	opName := name
	if name == "/" {
		opName = "div"
	}
	if flags.Has(DisableOp) && !newModel && l0 > 2048 {
		return nil, nil, 0, 0, errOpArg(input, opName)
	}
	if flags.Has(Limits) && !newModel && (l0 > 256 || l1 > 1024) {
		return nil, nil, 0, 0, errOpArg(input, opName)
	}
	return a0, a1, l0, l1, nil
}

// OpDiv implements (/ a b) with floor division.
func OpDiv(a *Allocator, input NodePtr, maxCost Cost, flags Flags) (Reduction, error) {
	a0, a1, l0, l1, err := divArgs(a, input, flags, "/")
	if err != nil {
		return Reduction{}, err
	}
	var cost Cost
	if flags.Has(NewCostModel) {
		if cost, err = newDivCost(l0, l1); err != nil {
			return Reduction{}, err
		}
	} else {
		cost = divBaseCost + Cost(l0+l1)*divCostPerByte
	}
	if err := checkCost(cost, maxCost); err != nil {
		return Reduction{}, err
	}
	if a1.Sign() == 0 {
		return Reduction{}, errNode(KindDivisionByZero, input)
	}
	q, _ := floorDivMod(a0, a1)
	return newNumberAndCost(a, cost, q)
}

// OpDivmod implements (divmod a b), returning (quotient . remainder).
func OpDivmod(a *Allocator, input NodePtr, maxCost Cost, flags Flags) (Reduction, error) {
	a0, a1, l0, l1, err := divArgs(a, input, flags, "divmod")
	if err != nil {
		return Reduction{}, err
	}
	var cost Cost
	if flags.Has(NewCostModel) {
		if cost, err = newDivCost(l0, l1); err != nil {
			return Reduction{}, err
		}
	} else {
		cost = divmodBaseCost + Cost(l0+l1)*divmodCostPerByte
	}
	if err := checkCost(cost, maxCost); err != nil {
		return Reduction{}, err
	}
	if a1.Sign() == 0 {
		return Reduction{}, errNode(KindDivisionByZero, input)
	}
	q, r := floorDivMod(a0, a1)
	qn, err := a.NewNumber(q)
	if err != nil {
		return Reduction{}, err
	}
	rn, err := a.NewNumber(r)
	if err != nil {
		return Reduction{}, err
	}
	c := Cost(a.AtomLen(qn)+a.AtomLen(rn)) * mallocCostPerByte
	p, err := a.NewPair(qn, rn)
	if err != nil {
		return Reduction{}, err
	}
	return Reduction{cost + c, p}, nil
}

// OpMod implements (% a b) with floor semantics.
func OpMod(a *Allocator, input NodePtr, maxCost Cost, flags Flags) (Reduction, error) {
	a0, a1, l0, l1, err := divArgs(a, input, flags, "mod")
	if err != nil {
		return Reduction{}, err
	}
	var cost Cost
	if flags.Has(NewCostModel) {
		if cost, err = newDivCost(l0, l1); err != nil {
			return Reduction{}, err
		}
	} else {
		cost = divBaseCost + Cost(l0+l1)*divCostPerByte
	}
	if err := checkCost(cost, maxCost); err != nil {
		return Reduction{}, err
	}
	if a1.Sign() == 0 {
		return Reduction{}, errNode(KindDivisionByZero, input)
	}
	_, r := floorDivMod(a0, a1)
	return newNumberAndCost(a, cost, r)
}

// OpGr implements (> a b) on integers.
func OpGr(a *Allocator, input NodePtr, _ Cost, flags Flags) (Reduction, error) {
	var args [2]NodePtr
	if err := getArgs(a, input, args[:], ">"); err != nil {
		return Reduction{}, err
	}
	base, perByte := grBaseCost, grCostPerByte
	if flags.Has(NewCostModel) {
		base, perByte = newGrBaseCost, newGrCostPerByte
	}
	v0, l0, err := intAtom(a, args[0], ">")
	if err != nil {
		return Reduction{}, err
	}
	v1, l1, err := intAtom(a, args[1], ">")
	if err != nil {
		return Reduction{}, err
	}
	cost := base + Cost(l0+l1)*perByte
	if v0.Cmp(v1) > 0 {
		return Reduction{cost, a.One()}, nil
	}
	return Reduction{cost, Nil}, nil
}

// OpGrBytes implements (>s a b), comparing atoms as byte strings.
func OpGrBytes(a *Allocator, input NodePtr, _ Cost, _ Flags) (Reduction, error) {
	var args [2]NodePtr
	if err := getArgs(a, input, args[:], ">s"); err != nil {
		return Reduction{}, err
	}
	v0, err := atomArg(a, args[0], ">s")
	if err != nil {
		return Reduction{}, err
	}
	v1, err := atomArg(a, args[1], ">s")
	if err != nil {
		return Reduction{}, err
	}
	cost := grsBaseCost + Cost(len(v0)+len(v1))*grsCostPerByte
	if bytes.Compare(v0, v1) > 0 {
		return Reduction{cost, a.One()}, nil
	}
	return Reduction{cost, Nil}, nil
}

// OpStrlen implements (strlen atom).
func OpStrlen(a *Allocator, input NodePtr, _ Cost, _ Flags) (Reduction, error) {
	var args [1]NodePtr
	if err := getArgs(a, input, args[:], "strlen"); err != nil {
		return Reduction{}, err
	}
	size, err := atomLenArg(a, args[0], "strlen")
	if err != nil {
		return Reduction{}, err
	}
	n, err := a.NewNumber(big.NewInt(int64(size)))
	if err != nil {
		return Reduction{}, err
	}
	return mallocCost(a, strlenBaseCost+Cost(size)*strlenCostPerByte, n), nil
}

// OpSubstr implements (substr atom start [end]).
func OpSubstr(a *Allocator, input NodePtr, _ Cost, flags Flags) (Reduction, error) {
	var args [3]NodePtr
	argc, err := getVarargs(a, input, args[:], "substr")
	if err != nil {
		return Reduction{}, err
	}
	if argc < 2 || argc > 3 {
		return Reduction{}, errOpArg(input, fmt.Sprintf("Substring takes exactly 2 or 3 arguments, got %d", argc))
	}
	size, err := atomLenArg(a, args[0], "substr")
	if err != nil {
		return Reduction{}, err
	}
	start, err := i32Atom(a, args[1], "substr")
	if err != nil {
		return Reduction{}, err
	}
	end := int32(size)
	if argc == 3 {
		if end, err = i32Atom(a, args[2], "substr"); err != nil {
			return Reduction{}, err
		}
	}
	if end < 0 || start < 0 || int64(end) > int64(size) || end < start {
		return Reduction{}, errOpArg(input, "Invalid Indices for Substring")
	}
	r, err := a.NewSubstr(args[0], uint32(start), uint32(end))
	if err != nil {
		return Reduction{}, err
	}
	cost := Cost(1)
	if flags.Has(NewCostModel) {
		cost = newSubstrCost
	}
	return Reduction{cost, r}, nil
}

// OpConcat implements (concat atoms...).
func OpConcat(a *Allocator, input NodePtr, maxCost Cost, _ Flags) (Reduction, error) {
	cost := concatBaseCost
	total := 0
	var terms []NodePtr
	for arg, r, ok := a.Next(input); ok; arg, r, ok = a.Next(r) {
		if arg.IsPair() {
			return Reduction{}, errOpArg(arg, "concat on list")
		}
		l := a.AtomLen(arg)
		cost += concatCostPerArg + Cost(l)*(concatCostPerByte+mallocCostPerByte)
		if err := checkCost(cost, maxCost); err != nil {
			return Reduction{}, err
		}
		if l > 0 {
			total += l
			terms = append(terms, arg)
		}
	}
	n, err := a.NewConcat(total, terms)
	if err != nil {
		return Reduction{}, err
	}
	return Reduction{cost, n}, nil
}

func shiftAmount(a *Allocator, n NodePtr, name string) (int32, error) {
	s, err := i32Atom(a, n, name)
	if err != nil {
		return 0, err
	}
	if s < -65535 || s > 65535 {
		return 0, errNode(KindShiftTooLarge, n)
	}
	return s, nil
}

func shift(v *big.Int, s int32) *big.Int {
	if s > 0 {
		return v.Lsh(v, uint(s))
	}
	return v.Rsh(v, uint(-s)) // arithmetic: rounds toward negative infinity
}

// OpAsh implements (ash int shift), an arithmetic shift.
func OpAsh(a *Allocator, input NodePtr, _ Cost, _ Flags) (Reduction, error) {
	var args [2]NodePtr
	if err := getArgs(a, input, args[:], "ash"); err != nil {
		return Reduction{}, err
	}
	i0, l0, err := intAtom(a, args[0], "ash")
	if err != nil {
		return Reduction{}, err
	}
	s, err := shiftAmount(a, args[1], "ash")
	if err != nil {
		return Reduction{}, err
	}
	v := shift(i0, s)
	cost := ashiftBaseCost + (Cost(l0)+limbs(v))*ashiftCostPerByte
	return newNumberAndCost(a, cost, v)
}

// OpLsh implements (lsh atom shift), treating the atom as unsigned.
func OpLsh(a *Allocator, input NodePtr, _ Cost, _ Flags) (Reduction, error) {
	var args [2]NodePtr
	if err := getArgs(a, input, args[:], "lsh"); err != nil {
		return Reduction{}, err
	}
	b0, err := atomArg(a, args[0], "lsh")
	if err != nil {
		return Reduction{}, err
	}
	s, err := shiftAmount(a, args[1], "lsh")
	if err != nil {
		return Reduction{}, err
	}
	v := shift(new(big.Int).SetBytes(b0), s)
	cost := lshiftBaseCost + (Cost(len(b0))+limbs(v))*lshiftCostPerByte
	return newNumberAndCost(a, cost, v)
}

func binopReduction(name string, a *Allocator, acc *big.Int, input NodePtr, maxCost Cost,
	op func(z, x, y *big.Int) *big.Int, flags Flags) (Reduction, error) {
	newModel := flags.Has(NewCostModel)
	cost := logBaseCost
	for arg, r, ok := a.Next(input); ok; arg, r, ok = a.Next(r) {
		v, l, err := intAtom(a, arg, name)
		if err != nil {
			return Reduction{}, err
		}
		if newModel {
			cost += max(uint64(l), limbs(acc)) * logCostPerByte
		} else {
			cost += Cost(l) * logCostPerByte
		}
		op(acc, acc, v)
		cost += logCostPerArg
		if err := checkCost(cost, maxCost); err != nil {
			return Reduction{}, err
		}
	}
	return newNumberAndCost(a, cost, acc)
}

// OpLogand implements (logand ints...).
func OpLogand(a *Allocator, input NodePtr, maxCost Cost, flags Flags) (Reduction, error) {
	return binopReduction("logand", a, big.NewInt(-1), input, maxCost, (*big.Int).And, flags)
}

// OpLogior implements (logior ints...).
func OpLogior(a *Allocator, input NodePtr, maxCost Cost, flags Flags) (Reduction, error) {
	return binopReduction("logior", a, new(big.Int), input, maxCost, (*big.Int).Or, flags)
}

// OpLogxor implements (logxor ints...).
func OpLogxor(a *Allocator, input NodePtr, maxCost Cost, flags Flags) (Reduction, error) {
	return binopReduction("logxor", a, new(big.Int), input, maxCost, (*big.Int).Xor, flags)
}

// OpLognot implements (lognot int).
func OpLognot(a *Allocator, input NodePtr, _ Cost, _ Flags) (Reduction, error) {
	var args [1]NodePtr
	if err := getArgs(a, input, args[:], "lognot"); err != nil {
		return Reduction{}, err
	}
	v, l, err := intAtom(a, args[0], "lognot")
	if err != nil {
		return Reduction{}, err
	}
	v.Not(v)
	return newNumberAndCost(a, lognotBaseCost+Cost(l)*lognotCostPerByte, v)
}

// OpNot implements (not x).
func OpNot(a *Allocator, input NodePtr, _ Cost, _ Flags) (Reduction, error) {
	var args [1]NodePtr
	if err := getArgs(a, input, args[:], "not"); err != nil {
		return Reduction{}, err
	}
	if nilp(a, args[0]) {
		return Reduction{boolBaseCost, a.One()}, nil
	}
	return Reduction{boolBaseCost, Nil}, nil
}

func anyAll(a *Allocator, input NodePtr, maxCost Cost, all bool) (Reduction, error) {
	cost := boolBaseCost
	result := all
	for arg, r, ok := a.Next(input); ok; arg, r, ok = a.Next(r) {
		cost += boolCostPerArg
		if err := checkCost(cost, maxCost); err != nil {
			return Reduction{}, err
		}
		if all {
			result = result && !nilp(a, arg)
		} else {
			result = result || !nilp(a, arg)
		}
	}
	if result {
		return Reduction{cost, a.One()}, nil
	}
	return Reduction{cost, Nil}, nil
}

// OpAny implements (any xs...).
func OpAny(a *Allocator, input NodePtr, maxCost Cost, _ Flags) (Reduction, error) {
	return anyAll(a, input, maxCost, false)
}

// OpAll implements (all xs...).
func OpAll(a *Allocator, input NodePtr, maxCost Cost, _ Flags) (Reduction, error) {
	return anyAll(a, input, maxCost, true)
}

// OpCoinID implements (coinid parent_id puzzle_hash amount), the sha256 of the
// three values after strict validation of the amount encoding.
func OpCoinID(a *Allocator, input NodePtr, _ Cost, flags Flags) (Reduction, error) {
	var args [3]NodePtr
	if err := getArgs(a, input, args[:], "coinid"); err != nil {
		return Reduction{}, err
	}
	parent, err := atomArg(a, args[0], "coinid")
	if err != nil {
		return Reduction{}, err
	}
	if len(parent) != 32 {
		return Reduction{}, errOpArg(input, "CoinID Error: Invalid Parent Coin ID, not 32 bytes")
	}
	puzzleHash, err := atomArg(a, args[1], "coinid")
	if err != nil {
		return Reduction{}, err
	}
	if len(puzzleHash) != 32 {
		return Reduction{}, errOpArg(input, "CoinID Error: Invalid Puzzle Hash, not 32 bytes")
	}
	amount, err := atomArg(a, args[2], "coinid")
	if err != nil {
		return Reduction{}, err
	}
	if len(amount) > 0 {
		if amount[0]&0x80 != 0 {
			return Reduction{}, errOpArg(input, "CoinID Error: Invalid Amount: Amount is Negative")
		}
		if (len(amount) == 1 && amount[0] == 0) || (len(amount) > 1 && amount[0] == 0 && amount[1]&0x80 == 0) {
			return Reduction{}, errOpArg(input, "CoinID Error: Invalid Amount: Amount has leading zeroes")
		}
		if len(amount) > 9 || (len(amount) == 9 && amount[0] != 0) {
			return Reduction{}, errOpArg(input, "CoinID Error: Invalid Amount: Amount exceeds max coin amount")
		}
	}
	h := sha256.New()
	h.Write(parent)
	h.Write(puzzleHash)
	h.Write(amount)
	cost := coinidCost
	if flags.Has(NewCostModel) {
		cost = newCoinidCost
	}
	return newAtomAndCost(a, cost, h.Sum(nil))
}

// OpModpow implements (modpow base exponent modulus). The result takes the
// sign of the modulus (floor semantics).
func OpModpow(a *Allocator, input NodePtr, maxCost Cost, flags Flags) (Reduction, error) {
	newModel := flags.Has(NewCostModel)
	var args [3]NodePtr
	if err := getArgs(a, input, args[:], "modpow"); err != nil {
		return Reduction{}, err
	}
	base, bsize, err := intAtom(a, args[0], "modpow")
	if err != nil {
		return Reduction{}, err
	}
	exponent, esize, err := intAtom(a, args[1], "modpow")
	if err != nil {
		return Reduction{}, err
	}
	modulus, msize, err := intAtom(a, args[2], "modpow")
	if err != nil {
		return Reduction{}, err
	}
	cost, err := modpowCost(bsize, esize, msize, newModel)
	if err != nil {
		return Reduction{}, err
	}
	if err := checkCost(cost, maxCost); err != nil {
		return Reduction{}, err
	}
	if flags.Has(Limits) && !newModel && (bsize > 256 || esize > 256 || msize > 256) {
		return Reduction{}, errOpArg(input, "modpow")
	}
	if exponent.Sign() < 0 {
		return Reduction{}, errOpArg(input, "ModPow with Negative Exponent")
	}
	if modulus.Sign() == 0 {
		return Reduction{}, errNode(KindDivisionByZero, input)
	}
	var ret *big.Int
	if exponent.Sign() == 0 {
		_, ret = floorDivMod(big.NewInt(1), modulus)
	} else {
		// big.Int.Exp ignores the sign of m and returns a value in [0, |m|)
		ret = new(big.Int).Exp(base, exponent, modulus)
		if modulus.Sign() < 0 && ret.Sign() != 0 {
			ret.Add(ret, modulus)
		}
	}
	return newNumberAndCost(a, cost, ret)
}
