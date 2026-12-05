package clvm

// Flags selects dialect behaviour. The values match clvm_rs's ClvmFlags bits.
type Flags uint32

const (
	// CanonicalInts requires integers passed to operators that parse a small
	// unsigned integer (softfork cost and extension) to have no redundant
	// leading zeros.
	CanonicalInts Flags = 0x0001

	// NoUnknownOps makes unknown operators fail instead of being no-ops with a
	// well-defined cost.
	NoUnknownOps Flags = 0x0002

	// LimitHeap is accepted for compatibility. In clvm_rs the heap limit is a
	// property of the allocator chosen by the caller (see
	// NewLimitedAllocator); this flag has no effect inside the interpreter.
	LimitHeap Flags = 0x0004

	// RelaxedBLS makes g1_negate and g2_negate accept invalid points, as long
	// as the atoms have the right size.
	RelaxedBLS Flags = 0x0008

	// LimitSoftfork caps the softfork guard nesting depth (mempool mode).
	LimitSoftfork Flags = 0x0010

	// EnableGC is accepted for compatibility. clvm_rs uses it to reclaim heap
	// memory after some operators; the optimization does not change costs or
	// limit accounting, and this implementation does not perform it.
	EnableGC Flags = 0x0020

	// Limits enforces pre-hard-fork operand size limits on some arithmetic
	// and BLS operators. Mutually exclusive with NewCostModel.
	Limits Flags = 0x0040

	// EnableKeccakOpsOutsideGuard enables keccak256 (opcode 62) outside the
	// softfork guard.
	EnableKeccakOpsOutsideGuard Flags = 0x0100

	// DisableOp disables modpow (unless NewCostModel bounds it) and caps the
	// size of the dividend of div, divmod and mod.
	DisableOp Flags = 0x0200

	// EnableSha256Tree enables sha256tree (opcode 63) outside the softfork guard.
	EnableSha256Tree Flags = 0x0400

	// EnableSecpOps enables opcodes 64 (secp256k1_verify) and 65
	// (secp256r1_verify).
	EnableSecpOps Flags = 0x0800

	// Malachite selects an alternative bignum backend in clvm_rs. It has no
	// observable effect and is accepted for compatibility only.
	Malachite Flags = 0x1000

	// NewCostModel enables the revised operator cost model.
	NewCostModel Flags = 0x2000

	// SoftforkAccounting preserves atom, pair and heap accounting when
	// exiting a softfork guard.
	SoftforkAccounting Flags = 0x4000
)

// MempoolMode is the stricter set of flags used when running generators in
// the mempool. Like clvm_rs, it deliberately excludes Limits.
const MempoolMode = NoUnknownOps | LimitHeap | DisableOp | CanonicalInts | LimitSoftfork

// Has reports whether all bits of g are set in f.
func (f Flags) Has(g Flags) bool { return f&g == g }
