package clvm_test

import (
	"fmt"

	clvm "github.com/synthlike/go-clvm"
)

func ExampleRunProgram() {
	a := clvm.NewAllocator()
	prog, _ := clvm.ParseSExp(a, "(+ 2 5)") // add the first two items of the environment
	env, _ := clvm.ParseSExp(a, "(40 2)")
	res, err := clvm.RunProgram(a, clvm.NewChiaDialect(clvm.MempoolMode), prog, env, 11_000_000_000)
	if err != nil {
		fmt.Println(err)
		return
	}
	fmt.Println(clvm.FormatSExp(a, res.Node), res.Cost)
	// Output: 42 856
}

func ExampleNodeToBytesBackrefs() {
	a := clvm.NewAllocator()
	n, _ := clvm.ParseSExp(a, `("foo" . "foo")`)
	plain, _ := clvm.NodeToBytes(a, n)
	compact, _ := clvm.NodeToBytesBackrefs(a, n)
	fmt.Printf("%x\n%x\n", plain, compact)
	back, _ := clvm.NodeFromBytesBackrefs(a, compact)
	fmt.Println(clvm.FormatSExp(a, back))
	// Output:
	// ff83666f6f83666f6f
	// ff83666f6ffe02
	// ("foo" . "foo")
}
