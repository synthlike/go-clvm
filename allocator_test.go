package clvm

import (
	"errors"
	"testing"
)

func TestNewLimitedAllocatorBounds(t *testing.T) {
	a := NewLimitedAllocator(64)
	if cap(a.u8) > 64 {
		t.Errorf("initial heap capacity %d exceeds heap limit 64", cap(a.u8))
	}

	defer func() {
		if r := recover(); r == nil {
			t.Fatal("expected panic for negative heapLimit")
		}
	}()
	NewLimitedAllocator(-1)
}

func TestNewConcatEdgeCases(t *testing.T) {
	a := NewAllocator()
	p, err := a.NewPair(Nil, Nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := a.NewConcat(0, []NodePtr{p}); err == nil {
		t.Fatal("expected error for single pair in NewConcat")
	} else {
		var ee *EvalErr
		if !errors.As(err, &ee) || ee.Kind != KindInternal {
			t.Errorf("got %v, want KindInternal", err)
		}
	}
	if _, err := a.NewConcat(-1, nil); err == nil {
		t.Fatal("expected error for negative newSize in NewConcat")
	}
	small, err := a.NewSmallNumber(0x1234)
	if err != nil {
		t.Fatal(err)
	}
	before := a.AllocatedHeapSize()
	if _, err := a.NewConcat(1, []NodePtr{small, small}); err == nil {
		t.Fatal("expected error when SmallAtom exceeds newSize")
	}
	if a.AllocatedHeapSize() != before {
		t.Errorf("heap size grew on failed NewConcat: got %d, want %d", a.AllocatedHeapSize(), before)
	}
}

func TestNewSubstrSmallAtomHeapLimit(t *testing.T) {
	// SmallAtom 0x0080 (2 bytes: 0x00, 0x80). Substring [1:2] is [0x80],
	// which does not fit in SmallAtom and must allocate 1 byte on the heap.
	// ghostHeap starts at 1; adding 0x0080 adds 2 bytes -> HeapSize = 3.
	a := NewLimitedAllocator(3)
	n, err := a.NewSmallNumber(0x80)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := a.NewSubstr(n, 1, 2); !errors.Is(err, ErrOutOfMemory) {
		t.Fatalf("got %v, want ErrOutOfMemory", err)
	}
}
