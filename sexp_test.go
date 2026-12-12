package clvm

import (
	"strings"
	"testing"
)

func TestSExpDeepAndLong(t *testing.T) {
	const n = 20_000

	t.Run("long flat list", func(t *testing.T) {
		var sb strings.Builder
		sb.WriteByte('(')
		for i := range n {
			if i > 0 {
				sb.WriteByte(' ')
			}
			sb.WriteByte('1')
		}
		sb.WriteByte(')')
		in := sb.String()

		a := NewAllocator()
		node, err := ParseSExp(a, in)
		if err != nil {
			t.Fatal(err)
		}
		if got := FormatSExp(a, node); got != in {
			t.Fatalf("round-trip mismatch (len %d vs %d)", len(got), len(in))
		}
	})

	t.Run("deeply nested list", func(t *testing.T) {
		in := strings.Repeat("(", n) + "1" + strings.Repeat(")", n)
		a := NewAllocator()
		node, err := ParseSExp(a, in)
		if err != nil {
			t.Fatal(err)
		}
		if got := FormatSExp(a, node); got != in {
			t.Fatalf("FormatSExp mismatch (len %d vs %d)", len(got), len(in))
		}
		wantDis := strings.Repeat("(", n) + "q" + strings.Repeat(")", n)
		if got := Disassemble(a, node); got != wantDis {
			t.Fatalf("Disassemble mismatch (len %d vs %d)", len(got), len(wantDis))
		}
	})
}

func TestSExpTokenization(t *testing.T) {
	a := NewAllocator()

	n, err := ParseSExp(a, "(1;comment\n2)")
	if err != nil {
		t.Fatalf("inline comment: %v", err)
	}
	if got := FormatSExp(a, n); got != "(1 2)" {
		t.Errorf("inline comment: got %q, want %q", got, "(1 2)")
	}

	n, err = ParseSExp(a, `(foo"bar"'baz')`)
	if err != nil {
		t.Fatalf("adjacent quotes: %v", err)
	}
	if got := FormatSExp(a, n); got != `("foo" "bar" "baz")` {
		t.Errorf("adjacent quotes: got %q, want %q", got, `("foo" "bar" "baz")`)
	}

	// UTF-8 NBSP (0xc2 0xa0) should not split a bare symbol on byte 0xa0.
	sym := "a\u00a0b"
	n, err = ParseSExp(a, sym)
	if err != nil {
		t.Fatalf("non-ASCII symbol: %v", err)
	}
	if got := string(a.Atom(n)); got != sym {
		t.Errorf("non-ASCII symbol: got %x, want %x", got, sym)
	}
}

func TestSExpErrors(t *testing.T) {
	bad := []string{
		"",
		")",
		"(",
		"(1 2",
		"(. 1)",
		"(1 . )",
		"(1 . 2 3)",
		"(1 2) 3",
		`"unterminated`,
	}
	for _, s := range bad {
		a := NewAllocator()
		if _, err := ParseSExp(a, s); err == nil {
			t.Errorf("ParseSExp(%q): expected error, got nil", s)
		}
	}
}
