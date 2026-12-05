package brun

import (
	"bufio"
	"bytes"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// TestClvmFixtures runs the brun command-line fixtures from clvm (Python)
// tests/{brun,edge-cases,unknown-op}, as its cmds_test.py does. Each file
// holds a command line followed by the expected output.
//
// Successful runs must match the expected output exactly. For failures only
// the fact of failing is required: error messages follow clvm_rs, whose
// wording differs from the Python implementation that produced the
// fixtures. Message mismatches are logged with -v.
//
// A few fixtures encode Python-only behavior that clvm_rs (and so this port)
// does not have; for those the output clvm_rs produces is expected instead.
func TestClvmFixtures(t *testing.T) {
	root := filepath.Join("..", "..", "testdata", "clvm")
	var files []string
	for _, dir := range []string{"brun", "edge-cases", "unknown-op"} {
		m, err := filepath.Glob(filepath.Join(root, dir, "*.txt"))
		if err != nil || len(m) == 0 {
			t.Fatalf("no fixtures in %s: %v", dir, err)
		}
		files = append(files, m...)
	}
	slices.Sort(files)
	ran, msgDiffs := 0, 0
	for _, path := range files {
		name := strings.TrimPrefix(path, root+string(filepath.Separator))
		cmd, want := readFixture(t, path)
		args, err := shellSplit(cmd)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if len(args) == 0 || args[0] != "brun" {
			t.Logf("%s: skipping non-brun command %q", name, cmd)
			continue
		}
		ran++
		if alt, ok := clvmRsDivergences[name]; ok {
			want = alt
		}
		var out, errOut bytes.Buffer
		code := Run(args[1:], &out, &errOut)
		got := out.String()
		if slices.Contains(args, "-v") || slices.Contains(args, "--verbose") {
			// no trace output: compare only what precedes the trace
			want, _, _ = strings.Cut(want, "\n\n")
			want += "\n"
		}
		if strings.HasPrefix(want, "FAIL:") {
			if code == 0 || !strings.HasPrefix(got, "FAIL:") {
				t.Errorf("%s: %s\nwant failure %q\ngot %q", name, cmd, want, got)
			} else if firstLine(got) != firstLine(want) {
				msgDiffs++
				t.Logf("%s: message differs\n  python: %s\n  go:     %s", name, firstLine(want), firstLine(got))
			}
			continue
		}
		if got != want {
			t.Errorf("%s: %s\nwant %q\ngot  %q (stderr %q)", name, cmd, want, got, errOut.String())
		}
	}
	t.Logf("ran %d fixtures; %d failures with differently worded messages", ran, msgDiffs)
}

// clvmRsDivergences maps fixtures where Python clvm and clvm_rs disagree to
// the clvm_rs output, checked with tools/rsdiff at the pinned clvm_rs
// commit.
var clvmRsDivergences = map[string]string{
	// Python rejects negative operands to /; clvm_rs dropped that
	// restriction (it was a pre-hard-fork mempool rule) and floors.
	"brun/div-2.txt":        "cost = 1125\n-1096\n",
	"brun/div-3.txt":        "cost = 1125\n-1096\n",
	"brun/div-7.txt":        "cost = 1047\n-1\n",
	"brun/div-8.txt":        "cost = 1047\n-1\n",
	"brun/div-9.txt":        "cost = 1037\n()\n",
	"edge-cases/div-07.txt": "1\n",
	"edge-cases/div-09.txt": "1\n",
	// clvm_rs does not check the terminator of the inner list in the
	// ((X) ...) syntax, so (+ . foo) runs +.
	"brun/double-cons-3.txt": "cost = 1168\n6\n",
}

func firstLine(s string) string {
	l, _, _ := strings.Cut(s, "\n")
	return l
}

// readFixture splits a fixture into its command (after leading # comments,
// joining backslash continuations) and the expected output.
func readFixture(t *testing.T, path string) (cmd, want string) {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	r := bufio.NewReader(bytes.NewReader(data))
	var parts []string
	for {
		line, err := r.ReadString('\n')
		line = strings.TrimRight(line, " \t\r\n")
		if strings.HasPrefix(line, "#") && err == nil {
			continue
		}
		if strings.HasSuffix(line, `\`) && err == nil {
			parts = append(parts, strings.TrimSuffix(line, `\`))
			continue
		}
		parts = append(parts, line)
		break
	}
	rest := new(strings.Builder)
	r.WriteTo(rest)
	return strings.Join(parts, ""), rest.String()
}

// shellSplit splits a command line like Python's shlex.split (POSIX mode).
func shellSplit(s string) ([]string, error) {
	var args []string
	var cur strings.Builder
	inArg := false
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c == '\'':
			inArg = true
			j := strings.IndexByte(s[i+1:], '\'')
			if j < 0 {
				return nil, errUnterminated
			}
			cur.WriteString(s[i+1 : i+1+j])
			i += j + 1
		case c == '"':
			inArg = true
			for i++; ; i++ {
				if i >= len(s) {
					return nil, errUnterminated
				}
				if s[i] == '"' {
					break
				}
				if s[i] == '\\' && i+1 < len(s) && strings.IndexByte("\\\"$`\n", s[i+1]) >= 0 {
					i++
				}
				cur.WriteByte(s[i])
			}
		case c == '\\' && i+1 < len(s):
			inArg = true
			i++
			cur.WriteByte(s[i])
		case c == ' ' || c == '\t' || c == '\n':
			if inArg {
				args = append(args, cur.String())
				cur.Reset()
				inArg = false
			}
		default:
			inArg = true
			cur.WriteByte(c)
		}
	}
	if inArg {
		args = append(args, cur.String())
	}
	return args, nil
}

var errUnterminated = &splitError{"unterminated quote"}

type splitError struct{ msg string }

func (e *splitError) Error() string { return e.msg }
