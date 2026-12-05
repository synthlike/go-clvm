// Package clvm implements CLVM, the Chialisp virtual machine: the
// allocator, the Chia dialect operators with their cost models, the
// run_program interpreter, and serialization with and without
// back-references.
//
// It is a port of clvm_rs and aims to match it exactly in results, costs,
// errors and allocator accounting under every flag combination. Programs
// are built in an Allocator, either parsed from text with ParseSExp or
// deserialized with NodeFromBytes, and run with RunProgram:
//
//	a := clvm.NewAllocator()
//	prog, _ := clvm.ParseSExp(a, "(+ 2 5)")
//	env, _ := clvm.ParseSExp(a, "(40 2)")
//	res, err := clvm.RunProgram(a, clvm.NewChiaDialect(clvm.MempoolMode), prog, env, 11_000_000_000)
package clvm
