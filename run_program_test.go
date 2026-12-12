package clvm

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

var flagNames = map[string]Flags{
	"CANONICAL_INTS":                  CanonicalInts,
	"NO_UNKNOWN_OPS":                  NoUnknownOps,
	"LIMIT_HEAP":                      LimitHeap,
	"RELAXED_BLS":                     RelaxedBLS,
	"LIMIT_SOFTFORK":                  LimitSoftfork,
	"ENABLE_GC":                       EnableGC,
	"LIMITS":                          Limits,
	"ENABLE_KECCAK_OPS_OUTSIDE_GUARD": EnableKeccakOpsOutsideGuard,
	"DISABLE_OP":                      DisableOp,
	"ENABLE_SHA256_TREE":              EnableSha256Tree,
	"ENABLE_SECP_OPS":                 EnableSecpOps,
	"MALACHITE":                       Malachite,
	"NEW_COST_MODEL":                  NewCostModel,
	"SOFTFORK_ACCOUNTING":             SoftforkAccounting,
}

type runProgramCase struct {
	Prg    string   `json:"prg"`
	Args   string   `json:"args"`
	Flags  []string `json:"flags"`
	Result *string  `json:"result"`
	Cost   uint64   `json:"cost"`
	Err    string   `json:"err"`
}

func mustParse(t *testing.T, a *Allocator, s string) NodePtr {
	t.Helper()
	n, err := ParseSExp(a, s)
	if err != nil {
		t.Fatalf("parsing %q: %v", s, err)
	}
	return n
}

// TestRunProgramCases runs the TEST_CASES table extracted from clvm_rs
// src/run_program.rs (testdata/clvm_rs/run_program_cases.json).
func TestRunProgramCases(t *testing.T) {
	data, err := os.ReadFile(filepath.Join("testdata", "clvm_rs", "run_program_cases.json"))
	if err != nil {
		t.Fatal(err)
	}
	var cases []runProgramCase
	if err := json.Unmarshal(data, &cases); err != nil {
		t.Fatal(err)
	}
	for _, tc := range cases {
		var flags Flags
		for _, name := range tc.Flags {
			f, ok := flagNames[name]
			if !ok {
				t.Fatalf("unknown flag %s", name)
			}
			flags |= f
		}
		// clvm_rs's test parser names the gated secp opcodes 64 and 65
		prg := strings.NewReplacer("secp256k1_verify_64", "0x40", "secp256r1_verify_65", "0x41").Replace(tc.Prg)
		runCase(t, prg, tc.Args, flags, tc.Result, tc.Cost, tc.Err)
	}
}

// runCase mirrors run_test_case in clvm_rs: on success it checks the result
// and exact cost, then reruns with one unit less and expects cost exceeded;
// on failure it compares the error text.
func runCase(t *testing.T, prgText, argsText string, flags Flags, result *string, cost uint64, wantErr string) {
	t.Helper()
	a := NewAllocator()
	prg := mustParse(t, a, prgText)
	args := mustParse(t, a, argsText)
	d := NewChiaDialect(flags)
	r, err := RunProgram(a, d, prg, args, cost)
	if err != nil {
		if result != nil {
			t.Errorf("%s: unexpected error: %v", prgText, err)
		} else if err.Error() != wantErr {
			t.Errorf("%s: error %q, want %q", prgText, err.Error(), wantErr)
		}
		return
	}
	if result == nil {
		t.Errorf("%s: expected error %q, got %s", prgText, wantErr, FormatSExp(a, r.Node))
		return
	}
	if want := mustParse(t, a, *result); !nodeEq(a, r.Node, want) {
		t.Errorf("%s: got %s, want %s", prgText, FormatSExp(a, r.Node), *result)
	}
	if r.Cost != cost {
		t.Errorf("%s: cost %d, want %d", prgText, r.Cost, cost)
	}
	if _, err := RunProgram(a, d, prg, args, cost-1); !errors.Is(err, ErrCostExceeded) {
		t.Errorf("%s: with max cost %d: got %v, want cost exceeded", prgText, cost-1, err)
	}
}

// TestFailureCost checks that a failed run reports the cost of what ran
// before the failure: a raise after a sum costs what the sum costs, and
// running out of cost reports at least the limit.
func TestFailureCost(t *testing.T) {
	a := NewAllocator()
	d := NewChiaDialect(0)
	sum, err := RunProgram(a, d, mustParse(t, a, "(+ (q . 2) (q . 3))"), Nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	// (x (+ (q . 2) (q . 3))): the sum runs, then x fails
	r, err := RunProgram(a, d, mustParse(t, a, "(x (+ (q . 2) (q . 3)))"), Nil, 0)
	var ee *EvalErr
	if !errors.As(err, &ee) || ee.Kind != KindRaise {
		t.Fatalf("error %v, want a raise", err)
	}
	if r.Cost <= sum.Cost {
		t.Errorf("raise cost %d, want more than the sum's %d", r.Cost, sum.Cost)
	}
	bare, err := RunProgram(a, d, mustParse(t, a, "(x)"), Nil, 0)
	if err == nil || bare.Cost >= r.Cost {
		t.Errorf("(x): cost %d, error %v; want less than %d", bare.Cost, err, r.Cost)
	}
	limited, err := RunProgram(a, d, mustParse(t, a, "(+ (q . 2) (q . 3))"), Nil, sum.Cost-1)
	if !errors.Is(err, ErrCostExceeded) || limited.Cost < sum.Cost-1 {
		t.Errorf("limited: cost %d, error %v", limited.Cost, err)
	}
}

func TestValidationCachesClearedOnError(t *testing.T) {
	a := NewAllocator()
	d := NewChiaDialect(0)
	// pubkey_for_exp populates validatedG1, then x raises an error
	prg := mustParse(t, a, "(x (pubkey_for_exp (q . 1)))")
	if _, err := RunProgram(a, d, prg, Nil, 0); !errors.Is(err, ErrRaise) {
		t.Fatalf("got %v, want ErrRaise", err)
	}
	if a.validatedG1 != nil || a.validatedG2 != nil {
		t.Errorf("validation caches not cleared after error: g1=%d g2=%d", len(a.validatedG1), len(a.validatedG2))
	}
}

func TestModpowCostOverflow(t *testing.T) {
	// 3.1 GiB fits in the 4 GiB heap; squaring it in signed int would overflow.
	if _, err := modpowCost(1, 3_100_000_000, 1, false); !errors.Is(err, ErrCostExceeded) {
		t.Errorf("old model large exponent: got %v, want ErrCostExceeded", err)
	}
	if _, err := modpowCost(1, 1, 1_000_000_000, false); !errors.Is(err, ErrCostExceeded) {
		t.Errorf("old model large modulus: got %v, want ErrCostExceeded", err)
	}
}
