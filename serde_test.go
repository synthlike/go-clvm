package clvm

import (
	"bytes"
	"compress/gzip"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path/filepath"
	"testing"
)

func mustHex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// TestSerdeRoundTrip ports check_round_trip from clvm_rs src/serde/test.rs:
// back-ref input -> tree -> plain bytes (stable) -> back-ref bytes equal to
// the input.
func TestSerdeRoundTrip(t *testing.T) {
	cases := []string{
		"01",
		"ff83666f6f83626172",
		"ff83666f6fff8362617280",
		"ffff0102ff0304",
		"ff01ff02ff03ff04ff05ff0680",
		"ff83666f6ffe02",
		"ff846c6f6e67ff86737472696e67ff826f66fffe0bff8474657874fffe1780",
		"ff83666f6ffffe01fffe01fffe01fffe01fffe01fffe0180",
	}
	for _, c := range cases {
		br := mustHex(t, c)
		a := NewAllocator()
		obj, err := NodeFromBytesBackrefs(a, br)
		if err != nil {
			t.Fatalf("%s: %v", c, err)
		}
		plain1, err := NodeToBytes(a, obj)
		if err != nil {
			t.Fatal(err)
		}
		a = NewAllocator()
		obj, err = NodeFromBytesBackrefs(a, plain1)
		if err != nil {
			t.Fatal(err)
		}
		plain2, _ := NodeToBytes(a, obj)
		if !bytes.Equal(plain1, plain2) {
			t.Errorf("%s: plain serializations differ", c)
		}
		a = NewAllocator()
		obj, err = NodeFromBytes(a, plain1)
		if err != nil {
			t.Fatal(err)
		}
		br2, err := NodeToBytesBackrefs(a, obj)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(br, br2) {
			t.Errorf("%s: back-ref serialization %x", c, br2)
		}
	}
}

func TestSerializeBackrefsLimit(t *testing.T) {
	a := NewAllocator()
	leaf, _ := a.NewAtom([]byte{1, 2, 3, 4, 5})
	l1, _ := a.NewPair(leaf, leaf)
	l2, _ := a.NewPair(l1, l1)
	l3, _ := a.NewPair(l2, l2)
	want := []byte{255, 255, 255, 133, 1, 2, 3, 4, 5, 254, 2, 254, 2, 254, 2}
	if got, _ := NodeToBytesBackrefs(a, l3); !bytes.Equal(got, want) {
		t.Errorf("got %v", got)
	}
	if got, err := NodeToBytesBackrefsLimit(a, l3, 15); err != nil || !bytes.Equal(got, want) {
		t.Errorf("limit 15: %v %v", got, err)
	}
	if _, err := NodeToBytesBackrefsLimit(a, l3, 14); !errors.Is(err, ErrOutOfMemory) {
		t.Errorf("limit 14: %v", err)
	}
}

// TestSerializeBomb ports test_deserialize_bomb from clvm (Python): a
// doubling tree is huge in plain form but tiny with back-references.
func TestSerializeBomb(t *testing.T) {
	makeBomb := func(a *Allocator, depth int) NodePtr {
		n, _ := a.NewAtom([]byte("the quick brown fox jumps over the lazy dogs"))
		for range depth {
			n, _ = a.NewPair(n, n)
		}
		return n
	}
	a := NewAllocator()
	b10 := makeBomb(a, 10)
	if p, err := NodeToBytes(a, b10); err != nil || len(p) != 47103 {
		t.Errorf("plain bomb_10: len %d err %v", len(p), err)
	}
	for depth, want := range map[int]int{10: 75, 20: 105, 30: 135} {
		n := makeBomb(a, depth)
		br, err := NodeToBytesBackrefs(a, n)
		if err != nil || len(br) != want {
			t.Errorf("bomb_%d with back-refs: len %d err %v, want %d", depth, len(br), err, want)
		}
		a2 := NewAllocator()
		back, err := NodeFromBytesBackrefs(a2, br)
		if err != nil || TreeHash(a2, back) != TreeHash(a, n) {
			t.Errorf("bomb_%d did not round-trip: %v", depth, err)
		}
	}
	if _, err := NodeToBytes(a, makeBomb(a, 20)); !errors.Is(err, ErrOutOfMemory) {
		t.Errorf("plain bomb_20 should exceed the default limit, got %v", err)
	}
}

// TestDeserializeGenerator round-trips a real block generator from clvm
// (Python) tests/generator.bin.gz.
func TestDeserializeGenerator(t *testing.T) {
	f, err := os.Open(filepath.Join("testdata", "clvm", "generator.bin.gz"))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	zr, err := gzip.NewReader(f)
	if err != nil {
		t.Fatal(err)
	}
	blob, err := io.ReadAll(zr)
	if err != nil {
		t.Fatal(err)
	}
	a := NewAllocator()
	n, err := NodeFromBytes(a, blob)
	if err != nil {
		t.Fatal(err)
	}
	out, err := NodeToBytes(a, n)
	if err != nil || !bytes.Equal(out, blob) {
		t.Fatalf("plain round trip failed: len %d err %v", len(out), err)
	}
	if SerializedLength(a, n) != uint64(len(blob)) {
		t.Errorf("SerializedLength %d, want %d", SerializedLength(a, n), len(blob))
	}
	br, err := NodeToBytesBackrefs(a, n)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("plain %d bytes, with back-references %d bytes", len(blob), len(br))
	if len(br) >= len(blob) {
		t.Errorf("back-ref form not smaller: %d >= %d", len(br), len(blob))
	}
	a2 := NewAllocator()
	n2, err := NodeFromBytesBackrefs(a2, br)
	if err != nil {
		t.Fatal(err)
	}
	if TreeHash(a2, n2) != TreeHash(a, n) {
		t.Error("back-ref round trip changed the tree")
	}
}

func TestDeserializeErrors(t *testing.T) {
	cases := []struct {
		hex     string
		backref bool
		want    error
	}{
		{"", false, ErrSerialization},
		{"ff01", false, ErrSerialization},                        // missing rest
		{"0101", false, ErrSerialization},                        // trailing bytes
		{"82ff", false, ErrSerialization},                        // atom runs past the end
		{"8101", false, ErrNonCanonical},                         // 1-byte atom < 0x80 with prefix
		{"c03f" + repeatHex("00", 0x3f), false, ErrNonCanonical}, // 2-byte prefix for a short atom
		{"fe01", false, ErrSerialization},                        // back-reference without support
		{"fe01", true, nil},                                      // back-reference to the (empty) stack
		{"ff01fe04", true, ErrBackreference},                     // path into an atom
		{"fc", false, ErrSerialization},                          // truncated 6-byte length
	}
	for _, c := range cases {
		a := NewAllocator()
		var err error
		if c.backref {
			_, err = NodeFromBytesBackrefs(a, mustHex(t, c.hex))
		} else {
			_, err = NodeFromBytes(a, mustHex(t, c.hex))
		}
		if c.want == nil {
			if err != nil {
				t.Errorf("%s: unexpected error %v", c.hex, err)
			}
		} else if !errors.Is(err, c.want) {
			t.Errorf("%s: got %v, want %v", c.hex, err, c.want)
		}
	}
}

func repeatHex(s string, n int) string {
	return string(bytes.Repeat([]byte(s), n))
}

func TestAtomLengthPrefixBoundaries(t *testing.T) {
	for _, size := range []int{0, 1, 0x3f, 0x40, 0x1fff, 0x2000, 0xfffff, 0x100000} {
		a := NewAllocator()
		atom := bytes.Repeat([]byte{0x80}, size)
		n, err := a.NewAtom(atom)
		if err != nil {
			t.Fatal(err)
		}
		b, err := NodeToBytesLimit(a, n, 1<<22)
		if err != nil {
			t.Fatal(err)
		}
		if uint64(len(b)) != serializedLengthAtom(atom) {
			t.Errorf("size %d: encoded %d bytes, predicted %d", size, len(b), serializedLengthAtom(atom))
		}
		back, err := NodeFromBytes(NewAllocator(), b)
		if err != nil {
			t.Errorf("size %d: %v", size, err)
			continue
		}
		_ = back
	}
}
