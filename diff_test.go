package clvm

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"encoding/hex"
	"fmt"
	"io"
	"math/big"
	"math/rand/v2"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// Differential tests against clvm_rs. They run only when CLVM_RSDIFF names a
// binary built from tools/rsdiff:
//
//	cargo build --release --manifest-path tools/rsdiff/Cargo.toml
//	CLVM_RSDIFF=tools/rsdiff/target/release/rsdiff go test -run Diff ./...

type rsdiff struct {
	cmd *exec.Cmd
	in  io.WriteCloser
	out *bufio.Scanner
}

func startRsdiff(t *testing.T) *rsdiff {
	t.Helper()
	path := os.Getenv("CLVM_RSDIFF")
	if path == "" {
		t.Skip("CLVM_RSDIFF not set")
	}
	cmd := exec.Command(path)
	in, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	outPipe, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	cmd.Stderr = os.Stderr
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	sc := bufio.NewScanner(outPipe)
	sc.Buffer(make([]byte, 1<<20), 1<<28)
	r := &rsdiff{cmd: cmd, in: in, out: sc}
	t.Cleanup(func() {
		in.Close()
		cmd.Wait()
	})
	return r
}

func (r *rsdiff) call(t *testing.T, line string) string {
	t.Helper()
	if _, err := fmt.Fprintln(r.in, line); err != nil {
		t.Fatal(err)
	}
	if !r.out.Scan() {
		t.Fatalf("rsdiff exited: %v", r.out.Err())
	}
	return r.out.Text()
}

func TestDiffSerializeBackrefsGenerator(t *testing.T) {
	r := startRsdiff(t)
	f, err := os.Open(filepath.Join("testdata", "clvm", "generator.bin.gz"))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	zr, _ := gzip.NewReader(f)
	blob, _ := io.ReadAll(zr)
	a := NewAllocator()
	n, err := NodeFromBytes(a, blob)
	if err != nil {
		t.Fatal(err)
	}
	ours, err := NodeToBytesBackrefs(a, n)
	if err != nil {
		t.Fatal(err)
	}
	theirs, _ := hex.DecodeString(r.call(t, "ser_br "+hex.EncodeToString(blob)))
	if !bytes.Equal(ours, theirs) {
		t.Errorf("back-ref serialization differs: ours %d bytes, clvm_rs %d bytes", len(ours), len(theirs))
	}
}

// progGen builds random programs biased toward valid operator applications,
// with occasional malformed forms, unknown opcodes and odd atoms.
type progGen struct {
	rng *rand.Rand
	a   *Allocator
	g1s [][]byte
	g2s [][]byte
}

var diffOpcodes = []byte{2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 16, 17, 18, 19, 20, 21, 22, 23,
	24, 25, 26, 27, 29, 30, 32, 33, 34, 36, 48, 49, 50, 51, 52, 53, 54, 55, 56, 57, 58, 59, 60, 61,
	62, 63, 64, 65}

func (g *progGen) atom() []byte {
	r := g.rng
	switch r.IntN(12) {
	case 0:
		return nil
	case 1:
		return []byte{byte(r.IntN(256))}
	case 2, 3:
		return NumberToBytes(big.NewInt(r.Int64N(2000) - 1000))
	case 4:
		b := make([]byte, r.IntN(40))
		for i := range b {
			b[i] = byte(r.IntN(256))
		}
		return b
	case 5:
		return g.g1s[r.IntN(len(g.g1s))]
	case 6:
		return g.g2s[r.IntN(len(g.g2s))]
	case 7:
		return []byte{0, 0, byte(r.IntN(256))} // non-canonical int
	case 8:
		n := new(big.Int).Lsh(big.NewInt(r.Int64N(1000)+1), uint(r.IntN(300)))
		if r.IntN(2) == 0 {
			n.Neg(n)
		}
		return NumberToBytes(n)
	case 9:
		return make([]byte, 32)
	case 10:
		return []byte{0xff, 0xff, byte(r.IntN(256))}
	}
	return []byte(strings.Repeat("ab", r.IntN(5)))
}

func (g *progGen) quoted(depth int) NodePtr {
	var v NodePtr
	if depth > 0 && g.rng.IntN(4) == 0 {
		v = g.list(g.rng.IntN(3), func() NodePtr { return g.quoted(depth - 1) })
	} else {
		v, _ = g.a.NewAtom(g.atom())
	}
	q, _ := g.a.NewPair(g.a.One(), v)
	return q
}

func (g *progGen) list(n int, elem func() NodePtr) NodePtr {
	l := Nil
	for range n {
		l, _ = g.a.NewPair(elem(), l)
	}
	return l
}

func (g *progGen) expr(depth int) NodePtr {
	r := g.rng
	if depth <= 0 || r.IntN(10) < 3 {
		if r.IntN(3) == 0 {
			p, _ := g.a.NewSmallNumber(uint32(r.IntN(16))) // environment path
			return p
		}
		return g.quoted(2)
	}
	var op NodePtr
	switch r.IntN(20) {
	case 0:
		op, _ = g.a.NewAtom(g.atom()) // anything, including unknown ops
	case 1:
		op, _ = g.a.NewAtom([]byte{0x13, 0xd6, 0x1f, 0x00})
	default:
		op, _ = g.a.NewSmallNumber(uint32(diffOpcodes[r.IntN(len(diffOpcodes))]))
	}
	if v, _ := g.a.SmallNumber(op); v == 36 && r.IntN(2) == 0 {
		// a plausible softfork: (softfork (q . cost) (q . ext) (q . prog) (q . env))
		inner := g.expr(depth - 1)
		args := []NodePtr{g.quotedNum(int64(r.IntN(3000))), g.quotedNum(int64(r.IntN(3))), g.quoteNode(inner), g.quoted(1)}
		l := Nil
		for i := len(args) - 1; i >= 0; i-- {
			l, _ = g.a.NewPair(args[i], l)
		}
		p, _ := g.a.NewPair(op, l)
		return p
	}
	if v, _ := g.a.SmallNumber(op); v == 2 && r.IntN(2) == 0 {
		// (a (q . prog) env)
		inner := g.expr(depth - 1)
		l := g.list(0, nil)
		l, _ = g.a.NewPair(g.expr(depth-1), l)
		l, _ = g.a.NewPair(g.quoteNode(inner), l)
		p, _ := g.a.NewPair(op, l)
		return p
	}
	args := g.list(r.IntN(4), func() NodePtr { return g.expr(depth - 1) })
	p, _ := g.a.NewPair(op, args)
	return p
}

func (g *progGen) quotedNum(v int64) NodePtr {
	n, _ := g.a.NewInt64(v)
	q, _ := g.a.NewPair(g.a.One(), n)
	return q
}

func (g *progGen) quoteNode(n NodePtr) NodePtr {
	q, _ := g.a.NewPair(g.a.One(), n)
	return q
}

var diffFlagSets = []Flags{
	0,
	NoUnknownOps,
	MempoolMode,
	NewCostModel,
	NewCostModel | MempoolMode,
	Limits,
	Limits | MempoolMode,
	EnableKeccakOpsOutsideGuard | EnableSha256Tree | EnableSecpOps,
	EnableSha256Tree | NewCostModel | NoUnknownOps,
	RelaxedBLS | CanonicalInts,
	SoftforkAccounting | LimitSoftfork,
}

func TestDiffRunProgram(t *testing.T) {
	r := startRsdiff(t)
	iters := 20000
	if s := os.Getenv("CLVM_RSDIFF_ITERS"); s != "" {
		fmt.Sscan(s, &iters)
	}
	rng := rand.New(rand.NewPCG(1, 2))
	g := &progGen{rng: rng}
	// a few valid points for the BLS operators
	{
		a := NewAllocator()
		for i := int64(1); i <= 3; i++ {
			for _, op := range []string{"(pubkey_for_exp (q . %d))", "(g2_map (q . %d))"} {
				res, err := RunProgram(a, NewChiaDialect(0), mustParse(t, a, fmt.Sprintf(op, i)), Nil, 0)
				if err != nil {
					t.Fatal(err)
				}
				b := append([]byte(nil), a.Atom(res.Node)...)
				if len(b) == 48 {
					g.g1s = append(g.g1s, b)
				} else {
					g.g2s = append(g.g2s, b)
				}
			}
		}
		g.g1s = append(g.g1s, append([]byte{0xc0}, make([]byte, 47)...))
	}
	mismatches := 0
	for i := range iters {
		g.a = NewAllocator()
		prg := g.expr(1 + rng.IntN(5))
		env := g.list(rng.IntN(4), func() NodePtr { return g.quoted(1) })
		prgBytes, err1 := NodeToBytes(g.a, prg)
		envBytes, err2 := NodeToBytes(g.a, env)
		if err1 != nil || err2 != nil {
			continue
		}
		flags := diffFlagSets[rng.IntN(len(diffFlagSets))]
		maxCost := []Cost{0, 10_000_000_000, Cost(rng.IntN(5000)), Cost(rng.IntN(5_000_000))}[rng.IntN(4)]
		want := r.call(t, fmt.Sprintf("run %d %d %x %x", flags, maxCost, prgBytes, envBytes))
		var got string
		a := NewAllocator()
		p, _ := NodeFromBytes(a, prgBytes)
		e, _ := NodeFromBytes(a, envBytes)
		res, err := RunProgram(a, NewChiaDialect(flags), p, e, maxCost)
		if err != nil {
			got = "err " + err.Error()
		} else if b, err := NodeToBytes(a, res.Node); err != nil {
			got = "err serialize " + err.Error()
		} else {
			got = fmt.Sprintf("ok %d %x", res.Cost, b)
		}
		if got != want {
			mismatches++
			if mismatches <= 10 {
				t.Errorf("case %d flags=%#x max_cost=%d\nprogram %s\nenv     %s\nclvm_rs: %s\ngo:      %s",
					i, flags, maxCost, FormatSExp(a, p), FormatSExp(a, e), want, got)
			}
		}
	}
	if mismatches > 0 {
		t.Errorf("%d of %d cases differ", mismatches, iters)
	}
}

func TestDiffDeserializeBackrefs(t *testing.T) {
	r := startRsdiff(t)
	rng := rand.New(rand.NewPCG(3, 4))
	alphabet := []byte{0x00, 0x01, 0x02, 0x05, 0x7f, 0x80, 0x81, 0x82, 0xbf, 0xc0, 0xc1, 0xe0, 0xf0, 0xf8, 0xfc, 0xfe, 0xff}
	mismatches := 0
	for i := range 20000 {
		b := make([]byte, 1+rng.IntN(24))
		for j := range b {
			if rng.IntN(3) == 0 {
				b[j] = byte(rng.IntN(256))
			} else {
				b[j] = alphabet[rng.IntN(len(alphabet))]
			}
		}
		want := r.call(t, "de_br "+hex.EncodeToString(b))
		var got string
		a := NewAllocator()
		n, err := NodeFromBytesBackrefs(a, b)
		if err != nil {
			got = "err " + err.Error()
		} else {
			out, _ := NodeToBytes(a, n)
			got = "ok " + hex.EncodeToString(out)
		}
		if got != want {
			mismatches++
			if mismatches <= 10 {
				t.Errorf("case %d input %x: clvm_rs %q, go %q", i, b, want, got)
			}
		}
	}
	if mismatches > 0 {
		t.Errorf("%d cases differ", mismatches)
	}
}
