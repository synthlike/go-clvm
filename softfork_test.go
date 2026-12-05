package clvm

import (
	"errors"
	"fmt"
	"testing"
)

// Ported from the softfork tests in clvm_rs src/run_program.rs.

func strp(s string) *string { return &s }

func TestSoftforkNewCostModelGrandfathered(t *testing.T) {
	// (q . 42) inside the guard costs 20 + 500 (new guard cost); evaluating
	// the four quoted softfork arguments costs 81, so the total is 601
	cases := []struct {
		prg     string
		flags   Flags
		budget  Cost
		cost    Cost // 0 means an error is expected
		wantErr string
	}{
		{"(softfork (q . 200) (q . 0) (q . (q . 42)) (q . ()))", NewCostModel, 700, 601, ""},
		{"(softfork (q . 200) (q . 0) (q . (q . 42)) (q . ()))", NewCostModel | NoUnknownOps, 700, 601, ""},
		{"(softfork (q . 200) (q . 1) (q . (q . 42)) (q . ()))", NewCostModel, 700, 601, ""},
		{"(softfork (q . 200) (q . 1) (q . (q . 42)) (q . ()))", NewCostModel | NoUnknownOps, 700, 601, ""},
		{"(softfork (q . 200) (q . 0) (q . (q . 42)) (q . ()))", 0, 500, 0, "softfork specified cost mismatch"},
		{"(softfork (q . 200) (q . 1) (q . (q . 42)) (q . ()))", 0, 500, 0, "softfork specified cost mismatch"},
		{"(softfork (q . 160) (q . 0) (q . (q . 42)) (q . ()))", NewCostModel, 700, 601, ""},
		{"(softfork (q . 161) (q . 0) (q . (q . 42)) (q . ()))", NewCostModel, 700, 601, ""},
		{"(softfork (q . 100) (q . 0) (q . (q . 42)) (q . ()))", NewCostModel, 700, 601, ""},
		{"(softfork (q . 100) (q . 1) (q . (q . 42)) (q . ()))", NewCostModel, 700, 601, ""},
		{"(softfork (q . 100) (q . 0) (q . (q . 42)) (q . ()))", 0, 500, 0, "cost exceeded or below zero"},
	}
	for _, tc := range cases {
		a := NewAllocator()
		prg := mustParse(t, a, tc.prg)
		r, err := RunProgram(a, NewChiaDialect(tc.flags), prg, Nil, tc.budget)
		if tc.cost == 0 {
			if err == nil || err.Error() != tc.wantErr {
				t.Errorf("%s flags=%#x: got %v, want error %q", tc.prg, tc.flags, err, tc.wantErr)
			}
			continue
		}
		if err != nil {
			t.Errorf("%s flags=%#x: unexpected error %v", tc.prg, tc.flags, err)
			continue
		}
		if r.Cost != tc.cost || r.Node != Nil {
			t.Errorf("%s flags=%#x: got %s cost %d, want () cost %d", tc.prg, tc.flags, FormatSExp(a, r.Node), r.Cost, tc.cost)
		}
	}
}

// TestSoftforkMatrix runs operator programs inside and outside the softfork
// guard, in consensus and mempool mode, for extensions 0, 1 and 2. Each
// program raises if its operator returns the wrong value, which is also what
// happens when the operator is unknown in consensus mode.
func TestSoftforkMatrix(t *testing.T) {
	cases := []struct {
		prg          string
		cost         Cost
		enabled      int   // first extension that enables the operator
		hardForkFlag Flags // flag enabling the operator outside the guard
		err          string
	}{
		{"(i (= (coinid (q . 0x1234500000000000000000000000000000000000000000000000000000000000) (q . 0x6789abcdef000000000000000000000000000000000000000000000000000000) (q . 123456789)) (q . 0x69bfe81b052bfc6bd7f3fb9167fec61793175b897c16a35827f947d5cc98e4bd)) (q . 0) (q x))", 1432, 0, 0, "clvm raise"},
		{"(i (= (coinid (q . 0x1234500000000000000000000000000000000000000000000000000000000000) (q . 0x6789abcdef000000000000000000000000000000000000000000000000000000) (q . 123456789)) (q . 0x69bfe81b052bfc6bd7f3fb9167fec61793175b897c16a35827f947d5cc98e4bc)) (q . 0) (q x))", 1432, 0, 0, ""},
		{"(i (= (modpow (q . 12345) (q . 6789) (q . 44444444444)) (q . 13456191581)) (q . 0) (q x))", 18241, 0, 0, ""},
		{"(i (= (modpow (q . 12345) (q . 6789) (q . 44444444444)) (q . 13456191582)) (q . 0) (q x))", 18241, 0, 0, "clvm raise"},
		{"(i (= (% (q . 80001) (q . 73)) (q . 66)) (q . 0) (q x))", 1564, 0, 0, ""},
		{"(i (= (% (q . 80001) (q . 73)) (q . 67)) (q . 0) (q x))", 1564, 0, 0, "clvm raise"},
		{"(i (= (g1_multiply  (q . 0x97f1d3a73197d7942695638c4fa9ac0fc3688c4f9774b905a14e3a3f171bac586c55e83ff97a1aeffb3af00adb22c6bb) (q . 2)) (q . 0xa572cbea904d67468808c8eb50a9450c9721db309128012543902d0ac358a62ae28f75bb8f1c7c42c39a8c5529bf0f4e)) (q . 0) (q x))", 706634, 0, 0, ""},
		{"(i (= (g1_multiply  (q . 0x97f1d3a73197d7942695638c4fa9ac0fc3688c4f9774b905a14e3a3f171bac586c55e83ff97a1aeffb3af00adb22c6bb) (q . 2)) (q . 0xa572cbea904d67468808c8eb50a9450c9721db309128012543902d0ac358a62ae28f75bb8f1c7c42c39a8c5529bf0f4f)) (q . 0) (q x))", 706634, 0, 0, "clvm raise"},
		{"(i (= (g1_negate (q . 0xb7f1d3a73197d7942695638c4fa9ac0fc3688c4f9774b905a14e3a3f171bac586c55e83ff97a1aeffb3af00adb22c6bb)) (q . 0xb7f1d3a73197d7942695638c4fa9ac0fc3688c4f9774b905a14e3a3f171bac586c55e83ff97a1aeffb3af00adb22c6bb)) (q . 0) (q x))", 706634, 0, 0, "clvm raise"},
		{"(i (= (g1_negate (q . 0xb2f1d3a73197d7942695638c4fa9ac0fc3688c4f9774b905a14e3a3f171bac586c55e83ff97a1aeffb3af00adb22c6bb)) (q . 0xb7f1d3a73197d7942695638c4fa9ac0fc3688c4f9774b905a14e3a3f171bac586c55e83ff97a1aeffb3af00adb22c6bb)) (q . 0) (q x))", 706634, 0, 0, "InvalidOperatorArg: atom is not a G1 point"},
		{"(i (= (g2_add (q . 0x93e02b6052719f607dacd3a088274f65596bd0d09920b61ab5da61bbdc7f5049334cf11213945d57e5ac7d055d042b7e024aa2b2f08f0a91260805272dc51051c6e47ad4fa403b02b4510b647ae3d1770bac0326a805bbefd48056c8c121bdb8) (q . 0x93e02b6052719f607dacd3a088274f65596bd0d09920b61ab5da61bbdc7f5049334cf11213945d57e5ac7d055d042b7e024aa2b2f08f0a91260805272dc51051c6e47ad4fa403b02b4510b647ae3d1770bac0326a805bbefd48056c8c121bdb8)) (q . 0xaa4edef9c1ed7f729f520e47730a124fd70662a904ba1074728114d1031e1572c6c886f6b57ec72a6178288c47c335771638533957d540a9d2370f17cc7ed5863bc0b995b8825e0ee1ea1e1e4d00dbae81f14b0bf3611b78c952aacab827a053)) (q . 0) (q x))", 3981700, 0, 0, ""},
		{"(i (= (g2_add (q . 0x93e12b6052719f607dacd3a088274f65596bd0d09920b61ab5da61bbdc7f5049334cf11213945d57e5ac7d055d042b7e024aa2b2f08f0a91260805272dc51051c6e47ad4fa403b02b4510b647ae3d1770bac0326a805bbefd48056c8c121bdb8) (q . 0x93e02b6052719f607dacd3a088274f65596bd0d09920b61ab5da61bbdc7f5049334cf11213945d57e5ac7d055d042b7e024aa2b2f08f0a91260805272dc51051c6e47ad4fa403b02b4510b647ae3d1770bac0326a805bbefd48056c8c121bdb8)) (q . 0xaa4edef9c1ed7f729f520e47730a124fd70662a904ba1074728114d1031e1572c6c886f6b57ec72a6178288c47c335771638533957d540a9d2370f17cc7ed5863bc0b995b8825e0ee1ea1e1e4d00dbae81f14b0bf3611b78c952aacab827a053)) (q . 0) (q x))", 3981700, 0, 0, "InvalidAllocatorArg: atom is not a G2 point"},
		{`(i (= (keccak256 (q . "foobar")) (q . 0x38d18acb67d25c8bb9942764b62f18e17054f66a817bd4295423adf9ed98873e)) (q . 0) (q x))`, 1134, 1, EnableKeccakOpsOutsideGuard, ""},
		{`(i (= (keccak256 (q . "foobar")) (q . 0x38d18acb67d25c8bb9942764b62f18e17054f66a817bd4295423adf9ed98873f)) (q . 0) (q x))`, 1134, 1, EnableKeccakOpsOutsideGuard, "clvm raise"},
	}
	result := func(err string) *string {
		if err == "" {
			return strp("()")
		}
		return nil
	}
	for _, tc := range cases {
		for _, mempool := range []bool{false, true} {
			for testExt := 0; testExt <= 2; testExt++ {
				var flags Flags
				if mempool {
					flags = NoUnknownOps
				}
				extEnabled := testExt <= 1
				var expectErr string
				switch {
				case !extEnabled && testExt < tc.enabled:
					if mempool {
						expectErr = "unimplemented operator"
					}
				case !extEnabled:
					if mempool {
						expectErr = "unknown softfork extension"
					}
				case testExt < tc.enabled:
					if mempool {
						expectErr = "unimplemented operator"
					} else {
						expectErr = "clvm raise"
					}
				default:
					expectErr = tc.err
				}
				sf := fmt.Sprintf("(softfork (q . %d) (q . %d) (q . (a %s (q . 0))) (q . 0))", tc.cost, testExt, tc.prg)
				runCase(t, sf, "()", flags, result(expectErr), tc.cost+81, expectErr)

				// outside the guard, without the hard fork flag
				outside := fmt.Sprintf("(a %s (q . 0))", tc.prg)
				outErr := tc.err
				if tc.hardForkFlag != 0 {
					if mempool {
						outErr = "unimplemented operator"
					} else {
						outErr = "clvm raise"
					}
				}
				var outResult *string
				if tc.err == "" && tc.hardForkFlag == 0 {
					outResult = strp("()")
				}
				runCase(t, outside, "()", flags, outResult, tc.cost-140, outErr)

				// outside the guard, with the hard fork flag
				runCase(t, outside, "()", flags|tc.hardForkFlag, result(tc.err), tc.cost-140, tc.err)
			}
		}
	}
}

func buildNestedSoftfork(depth int) (string, Cost) {
	prg := "(q . 42)"
	cost := quoteCost
	for range depth {
		param := guardCost + cost
		prg = fmt.Sprintf("(softfork (q . %d) (q . 0) (q . %s) (q . ()))", param, prg)
		cost = opCost + 4*quoteCost + param
	}
	return prg, cost
}

func TestLimitSoftforkStack(t *testing.T) {
	cases := []struct {
		depth   int
		flags   Flags
		wantErr error
	}{
		{20, LimitSoftfork, nil},
		{21, LimitSoftfork, ErrSoftforkStackDepth},
		{21, 0, nil},
	}
	for _, tc := range cases {
		prgText, cost := buildNestedSoftfork(tc.depth)
		a := NewAllocator()
		prg := mustParse(t, a, prgText)
		r, err := RunProgram(a, NewChiaDialect(tc.flags), prg, Nil, cost)
		if tc.wantErr != nil {
			if !errors.Is(err, tc.wantErr) {
				t.Errorf("depth %d: got %v, want %v", tc.depth, err, tc.wantErr)
			}
			continue
		}
		if err != nil || r.Cost != cost {
			t.Errorf("depth %d: got cost %d err %v, want cost %d", tc.depth, r.Cost, err, cost)
		}
	}
}

// TestSoftforkAllocatorRollback checks that pairs allocated inside a guard
// stop counting on exit, unless SoftforkAccounting is set. Evaluating the
// four softfork arguments allocates 4 pairs outside the guard; the inner
// program allocates 9 (3 conses and their 6 argument-list pairs).
func TestSoftforkAllocatorRollback(t *testing.T) {
	inner := "(c (q . 1) (c (q . 2) (c (q . 3) (q . ()))))"
	a := NewAllocator()
	r, err := RunProgram(a, NewChiaDialect(0), mustParse(t, a, inner), Nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	innerCost := r.Cost
	prgText := fmt.Sprintf("(softfork (q . %d) (q . 0) (q . %s) (q . ()))", innerCost+guardCost, inner)
	for _, keep := range []bool{false, true} {
		flags := Flags(0)
		if keep {
			flags = SoftforkAccounting
		}
		a := NewAllocator()
		prg := mustParse(t, a, prgText)
		before := a.PairCount()
		r, err := RunProgram(a, NewChiaDialect(flags), prg, Nil, 0)
		if err != nil || r.Node != Nil {
			t.Fatalf("keep=%v: got %v, %v", keep, r, err)
		}
		grew := a.PairCount() - before
		want := 4
		if keep {
			want = 4 + 9
		}
		if grew != want {
			t.Errorf("SoftforkAccounting=%v: pair count grew by %d, want %d", keep, grew, want)
		}
		if a.PeakPairCount()-before != 13 {
			t.Errorf("SoftforkAccounting=%v: peak pair count grew by %d, want 13", keep, a.PeakPairCount()-before)
		}
	}
}
