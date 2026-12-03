//go:build !linux

package main

import (
	"fmt"
	"os"
)

func runPortmap(_ []string) int {
	fmt.Fprintln(os.Stderr, "[portmap] this build has no portmap support (requires Linux + root)")
	return 2
}
