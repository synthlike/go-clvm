# go-clvm

A Go implementation of CLVM, the Chialisp virtual machine, ported from the
reference implementations [clvm](https://github.com/Chia-Network/clvm)
(Python) and [clvm_rs](https://github.com/Chia-Network/clvm_rs) (Rust).

It follows clvm_rs and aims to give the same results, costs, error text and
allocator accounting for every flag combination. The package includes:

- an allocator with clvm_rs's node representation and consensus limits;
- every Chia dialect operator: core, arithmetic, bitwise, BLS12-381,
  secp256k1/r1, keccak256, sha256tree, `coinid`, `modpow` and unknown-operator
  costing;
- both cost models and the `softfork` guard;
- serialization, with and without back-references.

## Library

```go
import clvm "github.com/synthlike/go-clvm"

a := clvm.NewAllocator()
prog, _ := clvm.ParseSExp(a, "(+ 2 5)") // add the first two environment items
env, _ := clvm.ParseSExp(a, "(40 2)")

res, err := clvm.RunProgram(a, clvm.NewChiaDialect(clvm.MempoolMode), prog, env, 11_000_000_000)
if err != nil {
	// *clvm.EvalErr; compare kinds with errors.Is(err, clvm.ErrCostExceeded) etc.
}
fmt.Println(clvm.FormatSExp(a, res.Node), res.Cost) // 42 856
```

The main entry points:

| Area | API |
| --- | --- |
| Running | `RunProgram`, `RunProgramWithTimeout`, `NewChiaDialect(flags)`; `maxCost` 0 means no limit; a failed run still reports the cost spent before it failed |
| Flags | `Flags` constants mirroring clvm_rs `ClvmFlags` (`NoUnknownOps`, `NewCostModel`, `EnableSecpOps`, …) and `MempoolMode` |
| Nodes | `Allocator` (`NewAtom`, `NewPair`, `NewNumber`, `Atom`, `Pair`, `Number`, checkpoints) |
| Bytes | `NodeFromBytes`, `NodeFromBytesBackrefs`, `NodeToBytes`, `NodeToBytesBackrefs`, `SerializedLength` |
| Text | `ParseSExp` (operator keywords, ints, `0x` hex, quoted strings), `FormatSExp`, `Disassemble` |
| Hashing | `TreeHash` (sha256 tree hash) |

Individual operators (`OpAdd`, `OpBlsVerify`, …) are exported with the
signature `OpFunc`, for building custom dialects through the `Dialect`
interface.

## brun

`cmd/brun` is a command-line runner compatible with clvm_tools `brun`:

```console
$ go build ./cmd/brun
$ ./brun -c '(+ (q . 7) (q . 1))'
cost = 796
8
$ ./brun -n '(c 2 5)' '(1 2)'
(1 . 2)
$ ./brun -x ff10ff02ff0580 ff0aff0b80     # (+ 2 5) with env (10 11), as bytecode
21
$ ./brun -d '(q . 128)'
820080
```

Options: `-c` print cost, `-n` print data without operator keywords, `-d`
print the result serialized in hex, `-x` read PROGRAM and ENV as hex, `-m`
maximum cost (default 11,000,000,000), `--strict`/`--mempool`,
`--new-cost-model`, and `--flags N` for raw flag bits. PROGRAM and ENV may
also be file names.

## Testing

```console
$ go test ./...
```

This runs:

- the clvm_rs operator conformance vectors (`testdata/clvm_rs/op-tests`);
- the clvm_rs `run_program` cases (results, costs, and failure at cost − 1);
- ported softfork, allocator-rollback and serialization tests;
- the 832 clvm (Python) brun fixtures through `cmd/brun`.

The vendored fixtures and their provenance are listed in
[testdata/clvm_rs/SOURCE.md](testdata/clvm_rs/SOURCE.md) and
[testdata/clvm/SOURCE.md](testdata/clvm/SOURCE.md).

Differential tests against clvm_rs are opt-in. They need a Rust toolchain
and network access, to fetch clvm_rs at the pinned commit:

```console
$ cargo build --release --manifest-path tools/rsdiff/Cargo.toml
$ CLVM_RSDIFF=tools/rsdiff/target/release/rsdiff go test -run Diff .
```

They compare random programs between the two implementations on result,
cost and error text. The programs cover all operators, malformed forms,
softfork guards, eleven flag sets and a range of cost limits. They also
fuzz the back-reference deserializer and compare the back-reference
serializer byte for byte on a real block generator. `CLVM_RSDIFF_ITERS`
sets the number of programs (default 20,000). A 200,000-program run found
no differences. That is strong evidence of agreement, but it is not a proof.

## Differences from clvm_rs and clvm

- **`EnableGC`** is accepted but does nothing. In clvm_rs it frees
  intermediate memory early, with no effect on results or accounting.
- **`Malachite`** (clvm_rs's alternative bignum backend) is accepted and
  ignored. Arithmetic uses `math/big`.
- **Error messages** follow clvm_rs's wording. The Python brun fixtures
  word many errors differently, so fixture failures are checked for failing,
  not for exact text.
- **Python-only rules.** The Python implementation rejects negative
  operands to `/` and an improper inner list in `((X) ...)`. clvm_rs, and so
  this port, does not. The affected fixtures expect clvm_rs's output.
- **brun** has no tracing (`-v`, `-t`), no symbol tables and no compiler
  stages. `Disassemble` uses clvm's classic keyword table, so operators added
  after `softfork` print as numbers, exactly as clvm_tools shows them.

## License

Apache License 2.0; see [LICENSE](LICENSE) and [NOTICE](NOTICE). This project
is a port of Apache-2.0 licensed code by Chia Network Inc.
