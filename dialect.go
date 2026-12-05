package clvm

// OperatorSet is the set of extra operators enabled inside a softfork guard.
type OperatorSet uint32

const (
	// OperatorSetDefault means no extension; a softfork naming an unknown
	// extension is rejected (or ignored in consensus mode).
	OperatorSetDefault OperatorSet = iota
	// OperatorSetBLS is extension 0. The BLS operators have since been
	// hard-forked into the main set, so it adds nothing.
	OperatorSetBLS
	// OperatorSetKeccak is extension 1, enabling keccak256.
	OperatorSetKeccak
	// OperatorSetPreHardFork is assigned to extensions 0 and 1 under the new
	// cost model. Their declared cost is ignored (grandfathered).
	OperatorSetPreHardFork
)

// Dialect defines the keywords, operators and softfork extensions of a CLVM
// variant.
type Dialect interface {
	QuoteKw() uint32
	ApplyKw() uint32
	SoftforkKw() uint32
	SoftforkExtension(ext uint32) OperatorSet
	Flags() Flags
	Op(a *Allocator, op NodePtr, args NodePtr, maxCost Cost, ext OperatorSet) (Reduction, error)
	AllowUnknownOps() bool
}

// ChiaDialect is the dialect used by the Chia blockchain.
type ChiaDialect struct {
	flags Flags
}

// NewChiaDialect returns the Chia dialect with the given flags. Limits and
// NewCostModel are mutually exclusive; NewCostModel wins.
func NewChiaDialect(flags Flags) *ChiaDialect {
	if flags.Has(NewCostModel) {
		flags &^= Limits
	}
	return &ChiaDialect{flags: flags}
}

func (d *ChiaDialect) QuoteKw() uint32    { return 1 }
func (d *ChiaDialect) ApplyKw() uint32    { return 2 }
func (d *ChiaDialect) SoftforkKw() uint32 { return 36 }
func (d *ChiaDialect) Flags() Flags       { return d.flags }

func (d *ChiaDialect) AllowUnknownOps() bool { return !d.flags.Has(NoUnknownOps) }

func (d *ChiaDialect) SoftforkExtension(ext uint32) OperatorSet {
	if d.flags.Has(NewCostModel) {
		if ext <= 1 {
			return OperatorSetPreHardFork
		}
		return OperatorSetDefault
	}
	switch ext {
	case 0:
		return OperatorSetBLS
	case 1:
		return OperatorSetKeccak
	}
	return OperatorSetDefault
}

// opTable maps single-byte opcodes to operators. Gated operators (modpow,
// keccak256, sha256tree, secp) are handled in Op.
var opTable = [256]OpFunc{
	3:  OpIf,
	4:  OpCons,
	5:  OpFirst,
	6:  OpRest,
	7:  OpListp,
	8:  OpRaise,
	9:  OpEq,
	10: OpGrBytes,
	11: OpSha256,
	12: OpSubstr,
	13: OpStrlen,
	14: OpConcat,
	16: OpAdd,
	17: OpSubtract,
	18: OpMultiply,
	19: OpDiv,
	20: OpDivmod,
	21: OpGr,
	22: OpAsh,
	23: OpLsh,
	24: OpLogand,
	25: OpLogior,
	26: OpLogxor,
	27: OpLognot,
	29: OpPointAdd,
	30: OpPubkeyForExp,
	32: OpNot,
	33: OpAny,
	34: OpAll,
	48: OpCoinID,
	49: OpBlsG1Subtract,
	50: OpBlsG1Multiply,
	51: OpBlsG1Negate,
	52: OpBlsG2Add,
	53: OpBlsG2Subtract,
	54: OpBlsG2Multiply,
	55: OpBlsG2Negate,
	56: OpBlsMapToG1,
	57: OpBlsMapToG2,
	58: OpBlsPairingIdentity,
	59: OpBlsVerify,
	61: OpMod,
}

func (d *ChiaDialect) unknown(a *Allocator, o, args NodePtr, flags Flags, maxCost Cost) (Reduction, error) {
	if flags.Has(NoUnknownOps) {
		return Reduction{}, errNode(KindUnimplemented, o)
	}
	return OpUnknown(a, o, args, maxCost, flags)
}

func (d *ChiaDialect) Op(a *Allocator, o NodePtr, args NodePtr, maxCost Cost, ext OperatorSet) (Reduction, error) {
	flags := d.flags
	if ext == OperatorSetKeccak || ext == OperatorSetPreHardFork {
		flags |= EnableKeccakOpsOutsideGuard
	}

	opLen := a.AtomLen(o)
	if opLen == 4 {
		// 4-byte opcodes are unknown operators with assigned cost; the secp
		// operators were given the encodings matching their fixed cost.
		b := a.Atom(o)
		switch uint32(b[0])<<24 | uint32(b[1])<<16 | uint32(b[2])<<8 | uint32(b[3]) {
		case 0x13d61f00:
			return OpSecp256k1Verify(a, args, maxCost, flags)
		case 0x1c3a8f00:
			return OpSecp256r1Verify(a, args, maxCost, flags)
		}
		return d.unknown(a, o, args, flags, maxCost)
	}
	if opLen != 1 {
		return d.unknown(a, o, args, flags, maxCost)
	}
	op, ok := a.SmallNumber(o)
	if !ok {
		return d.unknown(a, o, args, flags, maxCost)
	}
	var f OpFunc
	switch {
	case op == 60:
		if flags.Has(DisableOp) && !flags.Has(NewCostModel) {
			return Reduction{}, errNode(KindUnimplemented, o)
		}
		f = OpModpow
	case op == 62 && flags.Has(EnableKeccakOpsOutsideGuard):
		f = OpKeccak256
	case op == 63 && flags.Has(EnableSha256Tree):
		f = OpSha256Tree
	case op == 64 && flags.Has(EnableSecpOps):
		f = OpSecp256k1Verify
	case op == 65 && flags.Has(EnableSecpOps):
		f = OpSecp256r1Verify
	default:
		f = opTable[op]
	}
	if f == nil {
		return d.unknown(a, o, args, flags, maxCost)
	}
	return f(a, args, maxCost, flags)
}
