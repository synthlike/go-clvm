package clvm

import (
	"crypto/sha256"
	"fmt"
	"math/big"

	bls "github.com/consensys/gnark-crypto/ecc/bls12-381"
)

const (
	pointAddBaseCost   Cost = 101094
	pointAddCostPerArg Cost = 1343980

	pubkeyBaseCost    Cost = 1325730
	pubkeyCostPerByte Cost = 38

	blsG1SubtractBaseCost   Cost = 101094
	blsG1SubtractCostPerArg Cost = 1343980

	blsG1MultiplyBaseCost       Cost = 705500
	blsG1MultiplyCostPerByte    Cost = 10
	newBlsG1MultiplyBaseCost    Cost = 1_900_000
	newBlsG1MultiplyCostPerByte Cost = 24

	blsG1NegateBaseCost Cost = 1396 - 480

	blsG2AddBaseCost        Cost = 80000
	blsG2AddCostPerArg      Cost = 1950000
	blsG2SubtractBaseCost   Cost = 80000
	blsG2SubtractCostPerArg Cost = 1950000

	blsG2MultiplyBaseCost       Cost = 2100000
	blsG2MultiplyCostPerByte    Cost = 5
	newBlsG2MultiplyBaseCost    Cost = 3_000_000
	newBlsG2MultiplyCostPerByte Cost = 23

	blsG2NegateBaseCost Cost = 2164 - 960

	blsMapToG1BaseCost          Cost = 195000
	blsMapToG1CostPerByte       Cost = 4
	blsMapToG1CostPerDstByte    Cost = 4
	newBlsMapToG1BaseCost       Cost = 700_000
	newBlsMapToG1CostPerByte    Cost = 3
	newBlsMapToG1CostPerDstByte Cost = 2

	blsMapToG2BaseCost          Cost = 815000
	blsMapToG2CostPerByte       Cost = 4
	blsMapToG2CostPerDstByte    Cost = 4
	newBlsMapToG2BaseCost       Cost = 2_700_000
	newBlsMapToG2CostPerByte    Cost = 3
	newBlsMapToG2CostPerDstByte Cost = 2

	blsPairingBaseCost      Cost = 3000000
	blsPairingCostPerArg    Cost = 1200000
	newBlsPairingBaseCost   Cost = 1_000_000
	newBlsPairingCostPerArg Cost = 5_000_000
)

var (
	dstG1 = []byte("BLS_SIG_BLS12381G1_XMD:SHA-256_SSWU_RO_AUG_")
	dstG2 = []byte("BLS_SIG_BLS12381G2_XMD:SHA-256_SSWU_RO_AUG_")
)

func isAllZero(b []byte) bool {
	for _, x := range b {
		if x != 0 {
			return false
		}
	}
	return true
}

// parseG1 decodes a compressed G1 point with the same rules as chia-bls's
// G1Element::from_bytes: canonical infinity is exactly 0xc0 followed by zeros,
// the compression bit is required, and the point must be in the subgroup.
func parseG1(b []byte) (bls.G1Affine, error) {
	var p bls.G1Affine
	if len(b) != 48 {
		return p, fmt.Errorf("atom is not G1 size, 48 bytes")
	}
	zerosOnly := isAllZero(b[1:])
	if b[0]&0xc0 == 0xc0 {
		if b[0] != 0xc0 || !zerosOnly {
			return p, fmt.Errorf("non-canonical G1 infinity")
		}
		return p, nil // (0,0) is infinity
	}
	if b[0]&0xc0 != 0x80 {
		return p, fmt.Errorf("invalid G1 flag bits")
	}
	if zerosOnly {
		return p, fmt.Errorf("invalid G1 point")
	}
	if _, err := p.SetBytes(b); err != nil {
		return p, err
	}
	return p, nil
}

// parseG2 decodes a compressed G2 point like blst_p2_uncompress followed by a
// subgroup check.
func parseG2(b []byte) (bls.G2Affine, error) {
	var p bls.G2Affine
	if len(b) != 96 {
		return p, fmt.Errorf("atom is not G2 size, 96 bytes")
	}
	if b[0]&0x80 == 0 {
		return p, fmt.Errorf("G2 point is not compressed")
	}
	if _, err := p.SetBytes(b); err != nil {
		return p, err
	}
	return p, nil
}

// G1 parses the atom n as a G1 point.
func (a *Allocator) G1(n NodePtr) (bls.G1Affine, error) {
	if n.IsPair() {
		return bls.G1Affine{}, errAllocArg(n, "pair found, expected G1 point")
	}
	b := a.Atom(n)
	if len(b) != 48 {
		return bls.G1Affine{}, errAllocArg(n, "atom is not G1 size, 48 bytes")
	}
	p, err := parseG1(b)
	if err != nil {
		return p, errAllocArg(n, "atom is not a G1 point")
	}
	return p, nil
}

// G2 parses the atom n as a G2 point.
func (a *Allocator) G2(n NodePtr) (bls.G2Affine, error) {
	if n.IsPair() {
		return bls.G2Affine{}, errAllocArg(n, "pair found, expected G2 point")
	}
	b := a.Atom(n)
	if len(b) != 96 {
		return bls.G2Affine{}, errAllocArg(n, "atom is not G2 size, 96 bytes")
	}
	p, err := parseG2(b)
	if err != nil {
		return p, errAllocArg(n, "atom is not a G2 point")
	}
	return p, nil
}

// NewG1 allocates the compressed encoding of p.
func (a *Allocator) NewG1(p *bls.G1Affine) (NodePtr, error) {
	b := p.Bytes()
	a.addValidatedG1(b)
	return a.NewAtom(b[:])
}

// NewG2 allocates the compressed encoding of p.
func (a *Allocator) NewG2(p *bls.G2Affine) (NodePtr, error) {
	b := p.Bytes()
	a.addValidatedG2(b)
	return a.NewAtom(b[:])
}

func (a *Allocator) addValidatedG1(b [48]byte) {
	if a.validatedG1 == nil {
		a.validatedG1 = map[[48]byte]struct{}{}
	}
	a.validatedG1[b] = struct{}{}
}

func (a *Allocator) addValidatedG2(b [96]byte) {
	if a.validatedG2 == nil {
		a.validatedG2 = map[[96]byte]struct{}{}
	}
	a.validatedG2[b] = struct{}{}
}

func (a *Allocator) validateG1(n NodePtr, b [48]byte) error {
	if _, ok := a.validatedG1[b]; ok {
		return nil
	}
	if _, err := parseG1(b[:]); err != nil {
		return errOpArg(n, "atom is not a G1 point")
	}
	a.addValidatedG1(b)
	return nil
}

func (a *Allocator) validateG2(n NodePtr, b [96]byte) error {
	if _, ok := a.validatedG2[b]; ok {
		return nil
	}
	if _, err := parseG2(b[:]); err != nil {
		return errOpArg(n, "atom is not a G2 point")
	}
	a.addValidatedG2(b)
	return nil
}

func g1Infinity() bls.G1Jac {
	var j bls.G1Jac
	j.X.SetOne()
	j.Y.SetOne()
	return j
}

func g2Infinity() bls.G2Jac {
	var j bls.G2Jac
	j.X.SetOne()
	j.Y.SetOne()
	return j
}

func newG1AndCost(a *Allocator, cost Cost, j *bls.G1Jac) (Reduction, error) {
	var p bls.G1Affine
	p.FromJacobian(j)
	n, err := a.NewG1(&p)
	if err != nil {
		return Reduction{}, err
	}
	return Reduction{cost + 48*mallocCostPerByte, n}, nil
}

func newG2AndCost(a *Allocator, cost Cost, j *bls.G2Jac) (Reduction, error) {
	var p bls.G2Affine
	p.FromJacobian(j)
	n, err := a.NewG2(&p)
	if err != nil {
		return Reduction{}, err
	}
	return Reduction{cost + 96*mallocCostPerByte, n}, nil
}

// hashToCurveDST applies the RFC 9380 rule for domain separation tags longer
// than 255 bytes, which blst implements and gnark-crypto rejects.
func hashToCurveDST(dst []byte) []byte {
	if len(dst) <= 255 {
		return dst
	}
	h := sha256.New()
	h.Write([]byte("H2C-OVERSIZE-DST-"))
	h.Write(dst)
	return h.Sum(nil)
}

func hashToG1(msg, dst []byte) bls.G1Affine {
	p, err := bls.HashToG1(msg, hashToCurveDST(dst))
	if err != nil {
		panic("clvm: hash to G1 failed: " + err.Error())
	}
	return p
}

func hashToG2(msg, dst []byte) bls.G2Affine {
	p, err := bls.HashToG2(msg, hashToCurveDST(dst))
	if err != nil {
		panic("clvm: hash to G2 failed: " + err.Error())
	}
	return p
}

// OpPubkeyForExp implements (pubkey_for_exp int): the G1 generator times int
// mod the group order.
func OpPubkeyForExp(a *Allocator, input NodePtr, maxCost Cost, _ Flags) (Reduction, error) {
	var args [1]NodePtr
	if err := getArgs(a, input, args[:], "pubkey_for_exp"); err != nil {
		return Reduction{}, err
	}
	v, l, err := intAtom(a, args[0], "pubkey_for_exp")
	if err != nil {
		return Reduction{}, err
	}
	cost := pubkeyBaseCost + Cost(l)*pubkeyCostPerByte
	if err := checkCost(cost, maxCost); err != nil {
		return Reduction{}, err
	}
	var p bls.G1Affine
	p.ScalarMultiplicationBase(modGroupOrder(v))
	n, err := a.NewG1(&p)
	if err != nil {
		return Reduction{}, err
	}
	return Reduction{cost + 48*mallocCostPerByte, n}, nil
}

// OpPointAdd implements (point_add g1...), also known as g1_add.
func OpPointAdd(a *Allocator, input NodePtr, maxCost Cost, _ Flags) (Reduction, error) {
	cost := pointAddBaseCost
	total := g1Infinity()
	for arg, r, ok := a.Next(input); ok; arg, r, ok = a.Next(r) {
		cost += pointAddCostPerArg
		if err := checkCost(cost, maxCost); err != nil {
			return Reduction{}, err
		}
		p, err := a.G1(arg)
		if err != nil {
			return Reduction{}, err
		}
		var j bls.G1Jac
		j.FromAffine(&p)
		total.AddAssign(&j)
	}
	return newG1AndCost(a, cost, &total)
}

// OpBlsG1Subtract implements (g1_subtract first rest...).
func OpBlsG1Subtract(a *Allocator, input NodePtr, maxCost Cost, _ Flags) (Reduction, error) {
	cost := blsG1SubtractBaseCost
	if err := checkCost(cost, maxCost); err != nil {
		return Reduction{}, err
	}
	total := g1Infinity()
	isFirst := true
	for arg, r, ok := a.Next(input); ok; arg, r, ok = a.Next(r) {
		p, err := a.G1(arg)
		if err != nil {
			return Reduction{}, err
		}
		cost += blsG1SubtractCostPerArg
		if err := checkCost(cost, maxCost); err != nil {
			return Reduction{}, err
		}
		var j bls.G1Jac
		j.FromAffine(&p)
		if isFirst {
			total = j
		} else {
			total.SubAssign(&j)
		}
		isFirst = false
	}
	return newG1AndCost(a, cost, &total)
}

func scalarArg(a *Allocator, input, scalar NodePtr, name string, flags Flags, cost, perByte Cost, maxCost Cost) (*big.Int, Cost, error) {
	v, l, err := intAtom(a, scalar, name)
	if err != nil {
		return nil, 0, err
	}
	if flags.Has(Limits) && !flags.Has(NewCostModel) && l > 1024 {
		return nil, 0, errOpArg(input, name)
	}
	cost += Cost(l) * perByte
	if err := checkCost(cost, maxCost); err != nil {
		return nil, 0, err
	}
	return modGroupOrder(v), cost, nil
}

// OpBlsG1Multiply implements (g1_multiply point scalar).
func OpBlsG1Multiply(a *Allocator, input NodePtr, maxCost Cost, flags Flags) (Reduction, error) {
	var args [2]NodePtr
	if err := getArgs(a, input, args[:], "g1_multiply"); err != nil {
		return Reduction{}, err
	}
	cost, perByte := blsG1MultiplyBaseCost, blsG1MultiplyCostPerByte
	if flags.Has(NewCostModel) {
		cost, perByte = newBlsG1MultiplyBaseCost, newBlsG1MultiplyCostPerByte
	}
	if err := checkCost(cost, maxCost); err != nil {
		return Reduction{}, err
	}
	p, err := a.G1(args[0])
	if err != nil {
		return Reduction{}, err
	}
	s, cost, err := scalarArg(a, input, args[1], "g1_multiply", flags, cost, perByte, maxCost)
	if err != nil {
		return Reduction{}, err
	}
	var j bls.G1Jac
	j.FromAffine(&p)
	j.ScalarMultiplication(&j, s)
	return newG1AndCost(a, cost, &j)
}

// OpBlsG1Negate implements (g1_negate point). Unless RelaxedBLS is set the
// point must be valid; negation flips the sign bit of the encoding.
func OpBlsG1Negate(a *Allocator, input NodePtr, _ Cost, flags Flags) (Reduction, error) {
	strict := !flags.Has(RelaxedBLS)
	var args [1]NodePtr
	if err := getArgs(a, input, args[:], "g1_negate"); err != nil {
		return Reduction{}, err
	}
	point := args[0]
	atom, err := atomArg(a, point, "G1 atom")
	if err != nil {
		return Reduction{}, err
	}
	if len(atom) != 48 {
		return Reduction{}, errOpArg(point, "atom is not a G1 size, 48 bytes")
	}
	var blob [48]byte
	copy(blob[:], atom)
	if strict {
		if err := a.validateG1(point, blob); err != nil {
			return Reduction{}, err
		}
	}
	if blob[0]&0xe0 == 0xc0 {
		// compressed infinity: negation is a no-op, but charge the allocation
		return Reduction{blsG1NegateBaseCost + 48*mallocCostPerByte, point}, nil
	}
	blob[0] ^= 0x20
	if strict {
		a.addValidatedG1(blob)
	}
	return newAtomAndCost(a, blsG1NegateBaseCost, blob[:])
}

// OpBlsG2Add implements (g2_add g2...).
func OpBlsG2Add(a *Allocator, input NodePtr, maxCost Cost, _ Flags) (Reduction, error) {
	cost := blsG2AddBaseCost
	if err := checkCost(cost, maxCost); err != nil {
		return Reduction{}, err
	}
	total := g2Infinity()
	for arg, r, ok := a.Next(input); ok; arg, r, ok = a.Next(r) {
		p, err := a.G2(arg)
		if err != nil {
			return Reduction{}, err
		}
		cost += blsG2AddCostPerArg
		if err := checkCost(cost, maxCost); err != nil {
			return Reduction{}, err
		}
		var j bls.G2Jac
		j.FromAffine(&p)
		total.AddAssign(&j)
	}
	return newG2AndCost(a, cost, &total)
}

// OpBlsG2Subtract implements (g2_subtract first rest...).
func OpBlsG2Subtract(a *Allocator, input NodePtr, maxCost Cost, _ Flags) (Reduction, error) {
	cost := blsG2SubtractBaseCost
	if err := checkCost(cost, maxCost); err != nil {
		return Reduction{}, err
	}
	total := g2Infinity()
	isFirst := true
	for arg, r, ok := a.Next(input); ok; arg, r, ok = a.Next(r) {
		p, err := a.G2(arg)
		if err != nil {
			return Reduction{}, err
		}
		cost += blsG2SubtractCostPerArg
		if err := checkCost(cost, maxCost); err != nil {
			return Reduction{}, err
		}
		var j bls.G2Jac
		j.FromAffine(&p)
		if isFirst {
			total = j
		} else {
			total.SubAssign(&j)
		}
		isFirst = false
	}
	return newG2AndCost(a, cost, &total)
}

// OpBlsG2Multiply implements (g2_multiply point scalar).
func OpBlsG2Multiply(a *Allocator, input NodePtr, maxCost Cost, flags Flags) (Reduction, error) {
	var args [2]NodePtr
	if err := getArgs(a, input, args[:], "g2_multiply"); err != nil {
		return Reduction{}, err
	}
	cost, perByte := blsG2MultiplyBaseCost, blsG2MultiplyCostPerByte
	if flags.Has(NewCostModel) {
		cost, perByte = newBlsG2MultiplyBaseCost, newBlsG2MultiplyCostPerByte
	}
	if err := checkCost(cost, maxCost); err != nil {
		return Reduction{}, err
	}
	p, err := a.G2(args[0])
	if err != nil {
		return Reduction{}, err
	}
	s, cost, err := scalarArg(a, input, args[1], "g2_multiply", flags, cost, perByte, maxCost)
	if err != nil {
		return Reduction{}, err
	}
	var j bls.G2Jac
	j.FromAffine(&p)
	j.ScalarMultiplication(&j, s)
	return newG2AndCost(a, cost, &j)
}

// OpBlsG2Negate implements (g2_negate point).
func OpBlsG2Negate(a *Allocator, input NodePtr, _ Cost, flags Flags) (Reduction, error) {
	strict := !flags.Has(RelaxedBLS)
	var args [1]NodePtr
	if err := getArgs(a, input, args[:], "g2_negate"); err != nil {
		return Reduction{}, err
	}
	point := args[0]
	atom, err := atomArg(a, point, "G2 atom")
	if err != nil {
		return Reduction{}, err
	}
	if len(atom) != 96 {
		return Reduction{}, errOpArg(point, "atom is not G2 size, 96 bytes")
	}
	var blob [96]byte
	copy(blob[:], atom)
	if strict {
		if err := a.validateG2(point, blob); err != nil {
			return Reduction{}, err
		}
	}
	if blob[0]&0xe0 == 0xc0 {
		return Reduction{blsG2NegateBaseCost + 96*mallocCostPerByte, point}, nil
	}
	blob[0] ^= 0x20
	if strict {
		a.addValidatedG2(blob)
	}
	return newAtomAndCost(a, blsG2NegateBaseCost, blob[:])
}

func mapArgs(a *Allocator, input NodePtr, name string) ([2]NodePtr, int, error) {
	var args [2]NodePtr
	argc, err := getVarargs(a, input, args[:], name)
	if err != nil {
		return args, 0, err
	}
	if argc < 1 || argc > 2 {
		return args, 0, errOpArg(input, fmt.Sprintf("%s takes exactly 1 or 2 arguments, got %d", name, argc))
	}
	return args, argc, nil
}

// OpBlsMapToG1 implements (g1_map msg [dst]).
func OpBlsMapToG1(a *Allocator, input NodePtr, maxCost Cost, flags Flags) (Reduction, error) {
	args, argc, err := mapArgs(a, input, "g1_map")
	if err != nil {
		return Reduction{}, err
	}
	cost, perByte, perDstByte := blsMapToG1BaseCost, blsMapToG1CostPerByte, blsMapToG1CostPerDstByte
	if flags.Has(NewCostModel) {
		cost, perByte, perDstByte = newBlsMapToG1BaseCost, newBlsMapToG1CostPerByte, newBlsMapToG1CostPerDstByte
	}
	if err := checkCost(cost, maxCost); err != nil {
		return Reduction{}, err
	}
	msg, err := atomArg(a, args[0], "g1_map")
	if err != nil {
		return Reduction{}, err
	}
	cost += Cost(len(msg)) * perByte
	if err := checkCost(cost, maxCost); err != nil {
		return Reduction{}, err
	}
	dst := dstG1
	if argc == 2 {
		if dst, err = atomArg(a, args[1], "g1_map"); err != nil {
			return Reduction{}, err
		}
	}
	cost += Cost(len(dst)) * perDstByte
	if err := checkCost(cost, maxCost); err != nil {
		return Reduction{}, err
	}
	p := hashToG1(msg, dst)
	n, err := a.NewG1(&p)
	if err != nil {
		return Reduction{}, err
	}
	return Reduction{cost + 48*mallocCostPerByte, n}, nil
}

// OpBlsMapToG2 implements (g2_map msg [dst]).
func OpBlsMapToG2(a *Allocator, input NodePtr, maxCost Cost, flags Flags) (Reduction, error) {
	args, argc, err := mapArgs(a, input, "g2_map")
	if err != nil {
		return Reduction{}, err
	}
	cost, perByte, perDstByte := blsMapToG2BaseCost, blsMapToG2CostPerByte, blsMapToG2CostPerDstByte
	if flags.Has(NewCostModel) {
		cost, perByte, perDstByte = newBlsMapToG2BaseCost, newBlsMapToG2CostPerByte, newBlsMapToG2CostPerDstByte
	}
	if err := checkCost(cost, maxCost); err != nil {
		return Reduction{}, err
	}
	msg, err := atomArg(a, args[0], "g2_map")
	if err != nil {
		return Reduction{}, err
	}
	cost += Cost(len(msg)) * perByte
	dst := dstG2
	if argc == 2 {
		if dst, err = atomArg(a, args[1], "g2_map"); err != nil {
			return Reduction{}, err
		}
	}
	cost += Cost(len(dst)) * perDstByte
	if err := checkCost(cost, maxCost); err != nil {
		return Reduction{}, err
	}
	p := hashToG2(msg, dst)
	n, err := a.NewG2(&p)
	if err != nil {
		return Reduction{}, err
	}
	return Reduction{cost + 96*mallocCostPerByte, n}, nil
}

func pairingCosts(flags Flags) (Cost, Cost) {
	if flags.Has(NewCostModel) {
		return newBlsPairingBaseCost, newBlsPairingCostPerArg
	}
	return blsPairingBaseCost, blsPairingCostPerArg
}

// OpBlsPairingIdentity implements (bls_pairing_identity g1 g2 g1 g2 ...). It
// returns nil if the product of the pairings is the identity, and fails
// otherwise.
func OpBlsPairingIdentity(a *Allocator, input NodePtr, maxCost Cost, flags Flags) (Reduction, error) {
	cost, perArg := pairingCosts(flags)
	if err := checkCost(cost, maxCost); err != nil {
		return Reduction{}, err
	}
	var g1s []bls.G1Affine
	var g2s []bls.G2Affine
	args := input
	for !nilp(a, args) {
		cost += perArg
		if err := checkCost(cost, maxCost); err != nil {
			return Reduction{}, err
		}
		f, err := first(a, args)
		if err != nil {
			return Reduction{}, err
		}
		p1, err := a.G1(f)
		if err != nil {
			return Reduction{}, err
		}
		if args, err = rest(a, args); err != nil {
			return Reduction{}, err
		}
		if f, err = first(a, args); err != nil {
			return Reduction{}, err
		}
		p2, err := a.G2(f)
		if err != nil {
			return Reduction{}, err
		}
		if args, err = rest(a, args); err != nil {
			return Reduction{}, err
		}
		g1s = append(g1s, p1)
		g2s = append(g2s, p2)
	}
	if !pairingIsIdentity(g1s, g2s) {
		return Reduction{}, errNode(KindBLSPairingIdentityFailed, input)
	}
	return Reduction{cost, Nil}, nil
}

func pairingIsIdentity(g1s []bls.G1Affine, g2s []bls.G2Affine) bool {
	// pairs involving the point at infinity contribute the identity
	var p []bls.G1Affine
	var q []bls.G2Affine
	for i := range g1s {
		if g1s[i].IsInfinity() || g2s[i].IsInfinity() {
			continue
		}
		p = append(p, g1s[i])
		q = append(q, g2s[i])
	}
	if len(p) == 0 {
		return true
	}
	ok, err := bls.PairingCheck(p, q)
	return err == nil && ok
}

// OpBlsVerify implements (bls_verify sig pk msg pk msg ...) using the
// augmented scheme: each message is prefixed with its public key before
// hashing to G2.
func OpBlsVerify(a *Allocator, input NodePtr, maxCost Cost, flags Flags) (Reduction, error) {
	cost, perArg := pairingCosts(flags)
	perByte, perDstByte := blsMapToG2CostPerByte, blsMapToG2CostPerDstByte
	if flags.Has(NewCostModel) {
		perByte, perDstByte = newBlsMapToG2CostPerByte, newBlsMapToG2CostPerDstByte
	}
	if err := checkCost(cost, maxCost); err != nil {
		return Reduction{}, err
	}
	args := input
	f, err := first(a, args)
	if err != nil {
		return Reduction{}, err
	}
	sig, err := a.G2(f)
	if err != nil {
		return Reduction{}, err
	}
	if args, err = rest(a, args); err != nil {
		return Reduction{}, err
	}
	var pks []bls.G1Affine
	var msgs [][]byte
	for !nilp(a, args) {
		if f, err = first(a, args); err != nil {
			return Reduction{}, err
		}
		pk, err := a.G1(f)
		if err != nil {
			return Reduction{}, err
		}
		if args, err = rest(a, args); err != nil {
			return Reduction{}, err
		}
		if f, err = first(a, args); err != nil {
			return Reduction{}, err
		}
		msg, err := atomArg(a, f, "bls_verify message")
		if err != nil {
			return Reduction{}, err
		}
		if args, err = rest(a, args); err != nil {
			return Reduction{}, err
		}
		cost += perArg + Cost(len(msg))*perByte + Cost(len(dstG2))*perDstByte
		if err := checkCost(cost, maxCost); err != nil {
			return Reduction{}, err
		}
		pks = append(pks, pk)
		msgs = append(msgs, msg)
	}
	if !aggregateVerify(&sig, pks, msgs) {
		return Reduction{}, errNode(KindBLSVerifyFailed, input)
	}
	return Reduction{cost, Nil}, nil
}

// aggregateVerify mirrors chia-bls aggregate_verify: with no messages the
// signature must be infinity; public keys at infinity are rejected.
func aggregateVerify(sig *bls.G2Affine, pks []bls.G1Affine, msgs [][]byte) bool {
	if len(pks) == 0 {
		return sig.IsInfinity()
	}
	_, _, g1Gen, _ := bls.Generators()
	var negGen bls.G1Affine
	negGen.Neg(&g1Gen)
	p := []bls.G1Affine{negGen}
	q := []bls.G2Affine{*sig}
	for i := range pks {
		if pks[i].IsInfinity() {
			return false
		}
		pkBytes := pks[i].Bytes()
		aug := append(pkBytes[:], msgs[i]...)
		p = append(p, pks[i])
		q = append(q, hashToG2(aug, dstG2))
	}
	return pairingIsIdentity(p, q)
}
