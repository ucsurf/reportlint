// Command reportlint checks security disclosure reports written in markdown.
package main

import (
	"os"

	"github.com/ucsurf/reportlint/internal/cli"
)

func main() {
	os.Exit(cli.Run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
}
