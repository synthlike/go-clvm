// Command brun runs a CLVM program and prints its result.
//
//	brun -c '(+ (q . 7) (q . 1))'
//	cost = 796
//	8
package main

import (
	"os"

	"github.com/synthlike/go-clvm/internal/brun"
)

func main() {
	os.Exit(brun.Run(os.Args[1:], os.Stdout, os.Stderr))
}
