package clvm

import "fmt"

// ErrKind classifies an evaluation or serialization failure. The kinds mirror
// clvm_rs's EvalErr variants so that callers can distinguish, for example, a
// cost overrun from a program-raised exception.
type ErrKind int

const (
	KindSerialization ErrKind = iota
	KindNonCanonicalSerialization
	KindSerializationBackreference
	KindOutOfMemory
	KindPathIntoAtom
	KindTooManyPairs
	KindTooManyAtoms
	KindCostExceeded
	KindTimeout
	KindUnknownSoftforkExtension
	KindSoftforkCostMismatch
	KindInternal
	KindRaise
	KindInvalidNilTerminator
	KindDivisionByZero
	KindValueStackLimitReached
	KindEnvironmentStackLimitReached
	KindShiftTooLarge
	KindReserved
	KindInvalid
	KindUnimplemented
	KindInvalidOpArg
	KindInvalidAllocArg
	KindBLSPairingIdentityFailed
	KindBLSVerifyFailed
	KindSecp256Failed
	KindSoftforkStackDepthExceeded
)

var kindText = map[ErrKind]string{
	KindSerialization:                "bad encoding",
	KindNonCanonicalSerialization:    "non-canonical encoding",
	KindSerializationBackreference:   "invalid backreference during deserialisation",
	KindOutOfMemory:                  "Out of Memory",
	KindPathIntoAtom:                 "path into atom",
	KindTooManyPairs:                 "too many pairs",
	KindTooManyAtoms:                 "Too Many Atoms",
	KindCostExceeded:                 "cost exceeded or below zero",
	KindTimeout:                      "timeout",
	KindUnknownSoftforkExtension:     "unknown softfork extension",
	KindSoftforkCostMismatch:         "softfork specified cost mismatch",
	KindInternal:                     "Internal Error",
	KindRaise:                        "clvm raise",
	KindInvalidNilTerminator:         "Invalid Nil Terminator in operand list",
	KindDivisionByZero:               "Division by zero",
	KindValueStackLimitReached:       "Value Stack Limit Reached",
	KindEnvironmentStackLimitReached: "Environment Stack Limit Reached",
	KindShiftTooLarge:                "Shift too large",
	KindReserved:                     "Reserved operator",
	KindInvalid:                      "invalid operator",
	KindUnimplemented:                "unimplemented operator",
	KindInvalidOpArg:                 "InvalidOperatorArg",
	KindInvalidAllocArg:              "InvalidAllocatorArg",
	KindBLSPairingIdentityFailed:     "bls_pairing_identity failed",
	KindBLSVerifyFailed:              "bls_verify failed",
	KindSecp256Failed:                "Secp256 Verify Error: failed",
	KindSoftforkStackDepthExceeded:   "softfork stack depth exceeded",
}

// EvalErr is the error type returned by the interpreter, the operators and the
// serializers. Node is the offending node (for example the value passed to the
// raise operator) and is Nil for kinds that carry no node.
type EvalErr struct {
	Kind ErrKind
	Node NodePtr
	Msg  string
}

// Error renders the same text as clvm_rs's Display implementation.
func (e *EvalErr) Error() string {
	t := kindText[e.Kind]
	switch e.Kind {
	case KindInternal, KindInvalidOpArg, KindInvalidAllocArg:
		return fmt.Sprintf("%s: %s", t, e.Msg)
	}
	return t
}

// Is reports whether target is an *EvalErr of the same kind, so that
// errors.Is(err, clvm.ErrCostExceeded) works regardless of node and message.
func (e *EvalErr) Is(target error) bool {
	t, ok := target.(*EvalErr)
	return ok && t.Kind == e.Kind
}

// Sentinel values for use with errors.Is.
var (
	ErrSerialization        = &EvalErr{Kind: KindSerialization}
	ErrNonCanonical         = &EvalErr{Kind: KindNonCanonicalSerialization}
	ErrBackreference        = &EvalErr{Kind: KindSerializationBackreference}
	ErrOutOfMemory          = &EvalErr{Kind: KindOutOfMemory}
	ErrPathIntoAtom         = &EvalErr{Kind: KindPathIntoAtom}
	ErrTooManyPairs         = &EvalErr{Kind: KindTooManyPairs}
	ErrTooManyAtoms         = &EvalErr{Kind: KindTooManyAtoms}
	ErrCostExceeded         = &EvalErr{Kind: KindCostExceeded}
	ErrTimeout              = &EvalErr{Kind: KindTimeout}
	ErrUnknownSoftforkExt   = &EvalErr{Kind: KindUnknownSoftforkExtension}
	ErrSoftforkCostMismatch = &EvalErr{Kind: KindSoftforkCostMismatch}
	ErrRaise                = &EvalErr{Kind: KindRaise}
	ErrSoftforkStackDepth   = &EvalErr{Kind: KindSoftforkStackDepthExceeded}
)

func newErr(kind ErrKind) error { return &EvalErr{Kind: kind} }

func errNode(kind ErrKind, n NodePtr) error { return &EvalErr{Kind: kind, Node: n} }

func errOpArg(n NodePtr, msg string) error {
	return &EvalErr{Kind: KindInvalidOpArg, Node: n, Msg: msg}
}

func errAllocArg(n NodePtr, msg string) error {
	return &EvalErr{Kind: KindInvalidAllocArg, Node: n, Msg: msg}
}

func errInternal(n NodePtr, msg string) error {
	return &EvalErr{Kind: KindInternal, Node: n, Msg: msg}
}
