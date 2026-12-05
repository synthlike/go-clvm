// Package brun implements the brun command: run a CLVM program and print the
// result, compatible with brun from clvm_tools for the options it supports.
package brun

import (
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"

	clvm "github.com/synthlike/go-clvm"
)

// DefaultMaxCost is clvm_tools brun's default cost limit.
const DefaultMaxCost = 11_000_000_000

const usage = `usage: brun [options] PROGRAM [ENV]

Run a CLVM program. PROGRAM and ENV are s-expressions (or files containing
one), or hex-serialized bytecode with -x. ENV defaults to ().

options:
`

// Run executes brun with args (excluding the program name), writing to
// stdout and stderr. It returns the process exit code.
func Run(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("brun", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() {
		fmt.Fprint(stderr, usage)
		fs.PrintDefaults()
	}
	var (
		showCost   bool
		noKeywords bool
		dump       bool
		hexInput   bool
		strict     bool
		mempool    bool
		newCost    bool
		quiet      bool
		maxCost    uint64
		flagBits   uint
	)
	for _, name := range []string{"c", "cost"} {
		fs.BoolVar(&showCost, name, false, "print the cost")
	}
	for _, name := range []string{"n", "no-keywords"} {
		fs.BoolVar(&noKeywords, name, false, "print the result as data, without operator keywords")
	}
	for _, name := range []string{"d", "dump"} {
		fs.BoolVar(&dump, name, false, "print the result serialized, in hex")
	}
	for _, name := range []string{"x", "hex"} {
		fs.BoolVar(&hexInput, name, false, "read PROGRAM and ENV as hex-serialized bytecode")
	}
	for _, name := range []string{"m", "max-cost"} {
		fs.Uint64Var(&maxCost, name, DefaultMaxCost, "maximum cost (0 for no limit)")
	}
	fs.BoolVar(&strict, "strict", false, "alias for --mempool")
	fs.BoolVar(&mempool, "mempool", false, "run with mempool flags (unknown operators fail)")
	fs.BoolVar(&newCost, "new-cost-model", false, "use the new cost model")
	fs.UintVar(&flagBits, "flags", 0, "additional ClvmFlags bits")
	fs.BoolVar(&quiet, "quiet", false, "do not print the result")
	// accepted for clvm_tools compatibility; tracing is not implemented
	var verbose bool
	var backend string
	for _, name := range []string{"v", "verbose"} {
		fs.BoolVar(&verbose, name, false, "accepted for compatibility (no trace output)")
	}
	fs.StringVar(&backend, "backend", "", "accepted for compatibility (ignored)")

	if err := fs.Parse(interspersed(fs, args)); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if fs.NArg() < 1 || fs.NArg() > 2 {
		fs.Usage()
		return 2
	}
	progText := pathOrCode(fs.Arg(0))
	envText := "()"
	if hexInput {
		envText = "80"
	}
	if fs.NArg() == 2 {
		envText = pathOrCode(fs.Arg(1))
	}

	flags := clvm.Flags(flagBits)
	if strict || mempool {
		flags |= clvm.MempoolMode
	}
	if newCost {
		flags |= clvm.NewCostModel
	}

	a := clvm.NewAllocator()
	prog, env, err := readInputs(a, progText, envText, hexInput)
	if err != nil {
		fmt.Fprintf(stdout, "FAIL: %v\n", err)
		return 1
	}

	format := clvm.Disassemble
	if noKeywords {
		format = clvm.FormatSExp
	}
	res, err := clvm.RunProgram(a, clvm.NewChiaDialect(flags), prog, env, clvm.Cost(maxCost))
	if err != nil {
		var ee *clvm.EvalErr
		if errors.As(err, &ee) {
			fmt.Fprintf(stdout, "FAIL: %v %s\n", err, format(a, ee.Node))
		} else {
			fmt.Fprintf(stdout, "FAIL: %v\n", err)
		}
		return 1
	}
	if showCost {
		fmt.Fprintf(stdout, "cost = %d\n", res.Cost)
	}
	switch {
	case dump:
		b, err := clvm.NodeToBytesLimit(a, res.Node, 1<<62)
		if err != nil {
			fmt.Fprintf(stdout, "FAIL: %v\n", err)
			return 1
		}
		fmt.Fprintln(stdout, hex.EncodeToString(b))
	case quiet:
		fmt.Fprintln(stdout)
	default:
		fmt.Fprintln(stdout, format(a, res.Node))
	}
	return 0
}

func readInputs(a *clvm.Allocator, progText, envText string, hexInput bool) (prog, env clvm.NodePtr, err error) {
	read := func(s string) (clvm.NodePtr, error) {
		if !hexInput {
			return clvm.ParseSExp(a, s)
		}
		b, err := hex.DecodeString(strings.TrimSpace(s))
		if err != nil {
			return clvm.Nil, err
		}
		return clvm.NodeFromBytesBackrefs(a, b)
	}
	if prog, err = read(progText); err != nil {
		return
	}
	env, err = read(envText)
	return
}

// pathOrCode returns the contents of the file named s if it exists, else s.
func pathOrCode(s string) string {
	if b, err := os.ReadFile(s); err == nil {
		return string(b)
	}
	return s
}

// interspersed reorders args so flags may follow positional arguments, as
// argparse allows.
func interspersed(fs *flag.FlagSet, args []string) []string {
	var flags, positional []string
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if arg == "--" {
			positional = append(positional, args[i+1:]...)
			break
		}
		if len(arg) < 2 || arg[0] != '-' || isNumber(arg) {
			positional = append(positional, arg)
			continue
		}
		flags = append(flags, arg)
		name := strings.TrimLeft(arg, "-")
		if strings.Contains(name, "=") {
			continue
		}
		f := fs.Lookup(name)
		if f == nil {
			continue
		}
		if bf, ok := f.Value.(interface{ IsBoolFlag() bool }); ok && bf.IsBoolFlag() {
			continue
		}
		if i+1 < len(args) {
			i++
			flags = append(flags, args[i])
		}
	}
	return append(append(flags, "--"), positional...)
}

func isNumber(s string) bool {
	s = strings.TrimPrefix(s, "-")
	if s == "" {
		return false
	}
	for _, c := range s {
		if c < '0' || c > '9' {
			return false
		}
	}
	return true
}
