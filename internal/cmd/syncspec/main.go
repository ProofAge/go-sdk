// Command syncspec refreshes the bundled openapi.json that the contract test reads.
//
//	go run ./internal/cmd/syncspec
//
// It downloads https://docs.proofage.net/openapi.json. Set PROOFAGE_OPENAPI_SRC to a URL or
// a file path (such as ../proofage-docs/openapi.json before the docs are published) to read
// from there instead. The output goes to openapi.json in the current directory (run it from
// the module root), or to the path given with -o.
package main

import (
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"
)

const defaultSource = "https://docs.proofage.net/openapi.json"

func main() {
	out := flag.String("o", "openapi.json", "where to write the spec")
	flag.Parse()
	src := os.Getenv("PROOFAGE_OPENAPI_SRC")
	if src == "" {
		src = defaultSource
	}
	if err := run(src, *out); err != nil {
		fmt.Fprintln(os.Stderr, "syncspec:", err)
		os.Exit(1)
	}
	fmt.Println("syncspec: wrote", *out, "from", src)
}

func run(src, dest string) error {
	data, err := fetch(src)
	if err != nil {
		return err
	}
	var doc struct {
		OpenAPI string         `json:"openapi"`
		Paths   map[string]any `json:"paths"`
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		return fmt.Errorf("%s is not JSON: %w", src, err)
	}
	if doc.OpenAPI == "" || len(doc.Paths) == 0 {
		return fmt.Errorf("%s is not an OpenAPI document with paths", src)
	}
	if !bytes.HasSuffix(data, []byte("\n")) {
		data = append(data, '\n')
	}
	return os.WriteFile(dest, data, 0o644)
}

func fetch(src string) ([]byte, error) {
	if strings.HasPrefix(src, "http://") || strings.HasPrefix(src, "https://") {
		client := &http.Client{Timeout: 30 * time.Second}
		resp, err := client.Get(src)
		if err != nil {
			return nil, err
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			return nil, fmt.Errorf("GET %s: HTTP %d", src, resp.StatusCode)
		}
		return io.ReadAll(io.LimitReader(resp.Body, 32<<20))
	}
	return os.ReadFile(src)
}
