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
