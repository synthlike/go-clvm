package clvm

import (
	"bufio"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// The op-tests vectors come from clvm_rs (testdata/clvm_rs/op-tests). Each
// line is "op args... => expected | cost", where expected FAIL means the
// operator must return an error.

func nodeEq(a *Allocator, x, y NodePtr) bool {
	stack := [][2]NodePtr{{x, y}}
	for len(stack) > 0 {
		p := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		xf, xr, xok := a.Pair(p[0])
		yf, yr, yok := a.Pair(p[1])
		switch {
		case xok && yok:
			stack = append(stack, [2]NodePtr{xr, yr}, [2]NodePtr{xf, yf})
		case !xok && !yok:
			if !a.AtomEq(p[0], p[1]) {
				return false
			}
		default:
			return false
		}
	}
	return true
}

func withFlags(f OpFunc, extra Flags) OpFunc {
	return func(a *Allocator, args NodePtr, maxCost Cost, flags Flags) (Reduction, error) {
		return f(a, args, maxCost, flags|extra)
	}
}

func unknownOp(opcode ...byte) OpFunc {
	return func(a *Allocator, args NodePtr, maxCost Cost, flags Flags) (Reduction, error) {
		o, err := a.NewAtom(opcode)
		if err != nil {
			return Reduction{}, err
		}
		return OpUnknown(a, o, args, maxCost, flags)
	}
}

var opTestFuncs = map[string]OpFunc{
	"i": OpIf, "c": OpCons, "f": OpFirst, "r": OpRest, "l": OpListp, "x": OpRaise,
	"=": OpEq, "sha256": OpSha256, "+": OpAdd, "-": OpSubtract, "*": OpMultiply,
	"/": OpDiv, "divmod": OpDivmod, "%": OpMod, "substr": OpSubstr, "strlen": OpStrlen,
	"point_add": OpPointAdd, "pubkey_for_exp": OpPubkeyForExp, "concat": OpConcat,
	">": OpGr, ">s": OpGrBytes, "logand": OpLogand, "logior": OpLogior,
	"logxor": OpLogxor, "lognot": OpLognot, "ash": OpAsh, "lsh": OpLsh,
	"not": OpNot, "any": OpAny, "all": OpAll, "coinid": OpCoinID,
	"g1_add": OpPointAdd, "g1_subtract": OpBlsG1Subtract, "g1_multiply": OpBlsG1Multiply,
	"g1_negate": withFlags(OpBlsG1Negate, RelaxedBLS), "g1_negate_strict": OpBlsG1Negate,
	"g2_add": OpBlsG2Add, "g2_subtract": OpBlsG2Subtract, "g2_multiply": OpBlsG2Multiply,
	"g2_negate": withFlags(OpBlsG2Negate, RelaxedBLS), "g2_negate_strict": OpBlsG2Negate,
	"g1_map": OpBlsMapToG1, "g2_map": OpBlsMapToG2,
	"bls_pairing_identity": OpBlsPairingIdentity, "bls_verify": OpBlsVerify,
	"secp256k1_verify": OpSecp256k1Verify, "secp256r1_verify": OpSecp256r1Verify,
	"secp256k1_verify_64": OpSecp256k1Verify, "secp256r1_verify_65": OpSecp256r1Verify,
	"modpow": OpModpow, "keccak256": OpKeccak256, "sha256tree": OpSha256Tree,
	"unknown": unknownOp(0x00), "unknown_add": unknownOp(0x40),
	"unknown_mul": unknownOp(0x80), "unknown_concat": unknownOp(0xc0),
	"unknown_x2": unknownOp(0x01, 0x00), "unknown_add_x2": unknownOp(0x01, 0x40),
	"unknown_mul_x2": unknownOp(0x01, 0x80), "unknown_concat_x2": unknownOp(0x01, 0xc0),
}

// opTestFiles mirrors the rstest cases in clvm_rs src/test_ops.rs (the
// MALACHITE variants are omitted: that flag only swaps the Rust bignum
// backend).
var opTestFiles = []struct {
	name  string
	flags Flags
}{
	{"test-core-ops", 0}, {"test-core-ops-v2", NewCostModel},
	{"test-more-ops", 0}, {"test-more-ops-v2", NewCostModel},
	{"test-bls-ops", 0},
	{"test-blspy-g1", 0}, {"test-blspy-g1-v2", NewCostModel},
	{"test-blspy-g2", 0}, {"test-blspy-g2-v2", NewCostModel},
	{"test-blspy-hash", 0}, {"test-blspy-hash-v2", NewCostModel},
	{"test-blspy-pairing", 0}, {"test-blspy-pairing-v2", NewCostModel},
	{"test-blspy-verify", 0}, {"test-blspy-verify-v2", NewCostModel},
	{"test-bls-zk", 0}, {"test-bls-zk-v2", NewCostModel},
	{"test-secp-verify", 0}, {"test-secp-verify", NewCostModel},
	{"test-secp256k1", 0}, {"test-secp256k1", NewCostModel},
	{"test-secp256r1", 0}, {"test-secp256r1", NewCostModel},
	{"test-modpow", 0}, {"test-modpow-v2", NewCostModel},
	{"test-sha256", 0}, {"test-sha256-v2", NewCostModel},
	{"test-sha256tree", 0}, {"test-sha256tree-v2", NewCostModel},
	{"test-sha256tree-hash", 0}, {"test-sha256tree-hash-v2", NewCostModel},
	{"test-keccak256", 0}, {"test-keccak256-v2", NewCostModel},
	{"test-keccak256-generated", 0}, {"test-keccak256-generated-v2", NewCostModel},
	{"test-unknown-ops", 0}, {"test-unknown-ops-v2", NewCostModel},
}

func TestOpVectors(t *testing.T) {
	for _, tf := range opTestFiles {
		name := tf.name
		if tf.flags.Has(NewCostModel) && !strings.HasSuffix(name, "-v2") {
			name += "/new-cost"
		}
		t.Run(name, func(t *testing.T) {
			runOpTestFile(t, filepath.Join("testdata", "clvm_rs", "op-tests", tf.name+".txt"), tf.flags)
		})
	}
}

func runOpTestFile(t *testing.T, path string, flags Flags) {
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 1<<20), 1<<24)
	lineNo, cases := 0, 0
	for sc.Scan() {
		lineNo++
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, ";") {
			continue
		}
		opName, rest, _ := strings.Cut(line, " ")
		op, ok := opTestFuncs[opName]
		if !ok {
			t.Fatalf("%s:%d: unknown operator %q", path, lineNo, opName)
		}
		argStr, out, ok := strings.Cut(rest, "=>")
		if !ok {
			t.Fatalf("%s:%d: missing =>", path, lineNo)
		}
		expected, costStr, _ := strings.Cut(out, "|")
		expected = strings.TrimSpace(expected)
		var wantCost uint64
		if s := strings.TrimSpace(costStr); s != "" {
			if wantCost, err = strconv.ParseUint(s, 10, 64); err != nil {
				t.Fatalf("%s:%d: bad cost: %v", path, lineNo, err)
			}
		}
		cases++

		a := NewAllocator()
		args, err := parseArgList(a, argStr)
		if err != nil {
			t.Fatalf("%s:%d: parsing args: %v", path, lineNo, err)
		}
		r, err := op(a, args, 10_000_000_000, flags)
		if err != nil {
			if expected != "FAIL" {
				t.Errorf("%s:%d: %s: unexpected error %v", path, lineNo, line, err)
			}
			continue
		}
		if expected == "FAIL" {
			t.Errorf("%s:%d: %s: expected failure, got %s (cost %d)", path, lineNo, line, FormatSExp(a, r.Node), r.Cost)
			continue
		}
		want, err := ParseSExp(a, expected)
		if err != nil {
			t.Fatalf("%s:%d: parsing expected: %v", path, lineNo, err)
		}
		if !nodeEq(a, r.Node, want) {
			t.Errorf("%s:%d: %s: got %s", path, lineNo, line, FormatSExp(a, r.Node))
		}
		if r.Cost != wantCost {
			t.Errorf("%s:%d: %s: cost %d, want %d", path, lineNo, line, r.Cost, wantCost)
		}
	}
	if err := sc.Err(); err != nil {
		t.Fatal(err)
	}
	if cases == 0 {
		t.Fatalf("%s: no test cases", path)
	}
}

// parseArgList reads list elements up to a ")" or end of input, like
// parse_list in clvm_rs's test_ops.rs.
func parseArgList(a *Allocator, s string) (NodePtr, error) {
	p := &sexpParser{s: s, eofCloses: true}
	return p.parseList(a)
}
