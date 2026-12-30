// Command problems writes docs/problems.md, the documentation's catalogue of
// the API's problem types, from the server's own table.
//
//	go run ./scripts/docs/problems
package main

import (
	"fmt"
	"os"

	"github.com/blaktron/agentry/internal/apicontract"
)

func main() {
	if err := os.WriteFile("docs/problems.md", apicontract.Catalogue(), 0o644); err != nil { //nolint:gosec // a documentation page
		fmt.Fprintln(os.Stderr, "problems:", err)
		os.Exit(1)
	}
}
