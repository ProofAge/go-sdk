package main

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const spec = `{"openapi":"3.1.0","paths":{"/workspace":{"get":{}}}}`

func TestRunCopiesAFile(t *testing.T) {
	dir := t.TempDir()
	src := filepath.Join(dir, "in.json")
	dest := filepath.Join(dir, "out.json")
	if err := os.WriteFile(src, []byte(spec), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := run(src, dest); err != nil {
		t.Fatal(err)
	}
	got, _ := os.ReadFile(dest)
	if string(got) != spec+"\n" {
		t.Fatalf("%q", got)
	}
}

func TestRunDownloadsAURL(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/missing.json" {
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write([]byte(spec))
	}))
	defer srv.Close()
	dest := filepath.Join(t.TempDir(), "out.json")
	if err := run(srv.URL+"/openapi.json", dest); err != nil {
		t.Fatal(err)
	}
	if err := run(srv.URL+"/missing.json", dest); err == nil || !strings.Contains(err.Error(), "404") {
		t.Fatalf("%v", err)
	}
}

func TestRunRefusesNonSpecs(t *testing.T) {
	dir := t.TempDir()
	for name, body := range map[string]string{"html": "<html>", "empty paths": `{"openapi":"3.1.0","paths":{}}`, "no openapi": `{"paths":{"/a":{}}}`} {
		src := filepath.Join(dir, name)
		_ = os.WriteFile(src, []byte(body), 0o644)
		dest := filepath.Join(dir, name+".out")
		if err := run(src, dest); err == nil {
			t.Errorf("%s accepted", name)
		}
		if _, err := os.Stat(dest); err == nil {
			t.Errorf("%s: wrote the output anyway", name)
		}
	}
}
