// Command genfacts writes facts_gen.go, the reason and status types, from the x-proofage
// extension of the bundled openapi.json. Run it from the module root:
//
//	go generate .
package main

import (
	"flag"
	"fmt"
	"os"

	"github.com/ProofAge/go-sdk/internal/genfacts"
)

func main() {
	specPath := flag.String("spec", "openapi.json", "the bundled OpenAPI document")
	out := flag.String("o", "facts_gen.go", "where to write the generated file")
	flag.Parse()
	spec, err := os.ReadFile(*specPath)
	if err != nil {
		fail(err)
	}
	src, err := genfacts.Generate(spec)
	if err != nil {
		fail(err)
	}
	if err := os.WriteFile(*out, src, 0o644); err != nil {
		fail(err)
	}
	fmt.Println("genfacts: wrote", *out, "from", *specPath)
}

func fail(err error) {
	fmt.Fprintln(os.Stderr, "genfacts:", err)
	os.Exit(1)
}
