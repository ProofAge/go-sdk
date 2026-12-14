package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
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

// writeStandard builds a standard tree under dir: the given files and a manifest that
// lists them with their real hashes.
func writeStandard(t *testing.T, dir, version string, files map[string]string) {
	t.Helper()
	entries := map[string]any{}
	for rel, content := range files {
		path := filepath.Join(dir, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
		sum := sha256.Sum256([]byte(content))
		entries[rel] = map[string]any{"sha256": hex.EncodeToString(sum[:])}
	}
	writeManifest(t, dir, version, entries)
}

func writeManifest(t *testing.T, dir, version string, entries map[string]any) {
	t.Helper()
	data, err := json.MarshalIndent(map[string]any{"standard": version, "files": entries}, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "manifest.json"), append(data, '\n'), 0o644); err != nil {
		t.Fatal(err)
	}
}

func readFile(t *testing.T, path string) string {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

func TestSyncStandardCopiesTheListedFilesByteForByte(t *testing.T) {
	src, dest := t.TempDir(), t.TempDir()
	files := map[string]string{
		"fixtures/a.json":       "{\"a\":1}\r\n",
		"schemas/a.schema.json": "{}\n",
		"shared/errors.md":      "text\n",
	}
	writeStandard(t, src, "1", files)
	written, err := syncStandard(src, dest)
	if err != nil {
		t.Fatal(err)
	}
	if len(written) != 4 {
		t.Fatalf("written: %v", written)
	}
	for rel, want := range files {
		if got := readFile(t, filepath.Join(dest, filepath.FromSlash(rel))); got != want {
			t.Errorf("%s: %q", rel, got)
		}
	}
	if readFile(t, filepath.Join(dest, "manifest.json")) != readFile(t, filepath.Join(src, "manifest.json")) {
		t.Error("manifest.json differs")
	}
}

func TestSyncStandardDownloadsFromAURLBase(t *testing.T) {
	src := t.TempDir()
	writeStandard(t, src, "1", map[string]string{"fixtures/a.json": "{}\n"})
	srv := httptest.NewServer(http.FileServer(http.Dir(src)))
	defer srv.Close()
	dest := t.TempDir()
	if _, err := syncStandard(srv.URL, dest); err != nil {
		t.Fatal(err)
	}
	if readFile(t, filepath.Join(dest, "fixtures", "a.json")) != "{}\n" {
		t.Error("file not downloaded")
	}
}

func TestSyncStandardRefusesAFileWhoseHashDiffersAndWritesNothing(t *testing.T) {
	src, dest := t.TempDir(), t.TempDir()
	writeStandard(t, src, "1", map[string]string{"fixtures/a.json": "{}\n", "shared/b.md": "b\n"})
	if err := os.WriteFile(filepath.Join(src, "shared", "b.md"), []byte("tampered\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := syncStandard(src, dest); err == nil || !strings.Contains(err.Error(), "shared/b.md") {
		t.Fatalf("%v", err)
	}
	entries, _ := os.ReadDir(dest)
	if len(entries) != 0 {
		t.Fatalf("wrote %d entries anyway", len(entries))
	}
}

func TestSyncStandardRefusesAPathOutsideFixturesAndShared(t *testing.T) {
	for _, rel := range []string{"../x.json", "/etc/x", "fixtures/sub/x.json", "other/x.json", "fixtures/..", "fixtures/x y.json"} {
		src, dest := t.TempDir(), t.TempDir()
		sum := sha256.Sum256([]byte("x"))
		writeManifest(t, src, "1", map[string]any{rel: map[string]any{"sha256": hex.EncodeToString(sum[:])}})
		if _, err := syncStandard(src, dest); err == nil {
			t.Errorf("%q accepted", rel)
		}
		entries, _ := os.ReadDir(dest)
		if len(entries) != 0 {
			t.Errorf("%q: wrote %d entries anyway", rel, len(entries))
		}
	}
}

func TestSyncStandardRefusesAnotherStandardVersion(t *testing.T) {
	src, dest := t.TempDir(), t.TempDir()
	writeStandard(t, src, "2", map[string]string{"fixtures/a.json": "{}\n"})
	if _, err := syncStandard(src, dest); err == nil || !strings.Contains(err.Error(), "standard") {
		t.Fatalf("%v", err)
	}
	entries, _ := os.ReadDir(dest)
	if len(entries) != 0 {
		t.Fatal("wrote files of another standard")
	}
}

func TestSyncStandardRemovesAVendoredFileTheManifestDropped(t *testing.T) {
	src, dest := t.TempDir(), t.TempDir()
	writeStandard(t, src, "1", map[string]string{"fixtures/a.json": "{}\n", "fixtures/old.json": "{}\n"})
	if _, err := syncStandard(src, dest); err != nil {
		t.Fatal(err)
	}
	writeStandard(t, src, "1", map[string]string{"fixtures/a.json": "{}\n"})
	if _, err := syncStandard(src, dest); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dest, "fixtures", "old.json")); err == nil {
		t.Fatal("old.json is still there")
	}
	if _, err := os.Stat(filepath.Join(dest, "fixtures", "a.json")); err != nil {
		t.Fatal(err)
	}
}

func TestCheckIsEmptyWhenNothingDiffers(t *testing.T) {
	dir := t.TempDir()
	specSrc := filepath.Join(dir, "in.json")
	specPath := filepath.Join(dir, "openapi.json")
	_ = os.WriteFile(specSrc, []byte(spec), 0o644)
	if err := run(specSrc, specPath); err != nil {
		t.Fatal(err)
	}
	stdSrc, stdDest := filepath.Join(dir, "src"), filepath.Join(dir, "dest")
	_ = os.MkdirAll(stdSrc, 0o755)
	_ = os.MkdirAll(stdDest, 0o755)
	writeStandard(t, stdSrc, "1", map[string]string{"fixtures/a.json": "{}\n"})
	if _, err := syncStandard(stdSrc, stdDest); err != nil {
		t.Fatal(err)
	}
	diffs, err := check(specSrc, specPath, stdSrc, stdDest, "v1")
	if err != nil || len(diffs) != 0 {
		t.Fatalf("%v %v", diffs, err)
	}
	// No tag known yet: nothing to compare against a tag, the manifest still is.
	diffs, err = check(specSrc, specPath, stdSrc, stdDest, "")
	if err != nil || len(diffs) != 0 {
		t.Fatalf("%v %v", diffs, err)
	}
}

func TestCheckReportsAChangedSpecAndAChangedManifest(t *testing.T) {
	dir := t.TempDir()
	specSrc := filepath.Join(dir, "in.json")
	specPath := filepath.Join(dir, "openapi.json")
	_ = os.WriteFile(specSrc, []byte(spec), 0o644)
	_ = os.WriteFile(specPath, []byte(spec+"\n"), 0o644)
	stdSrc, stdDest := filepath.Join(dir, "src"), filepath.Join(dir, "dest")
	_ = os.MkdirAll(stdSrc, 0o755)
	_ = os.MkdirAll(stdDest, 0o755)
	writeStandard(t, stdSrc, "1", map[string]string{"fixtures/a.json": "{}\n"})
	if _, err := syncStandard(stdSrc, stdDest); err != nil {
		t.Fatal(err)
	}
	// The live spec gains a path and the live manifest a file.
	_ = os.WriteFile(specSrc, []byte(`{"openapi":"3.1.0","paths":{"/workspace":{"get":{}},"/new":{"get":{}}}}`), 0o644)
	writeStandard(t, stdSrc, "1", map[string]string{"fixtures/a.json": "{}\n", "fixtures/b.json": "{}\n"})
	diffs, err := check(specSrc, specPath, stdSrc, stdDest, "v1")
	if err != nil {
		t.Fatal(err)
	}
	joined := strings.Join(diffs, "\n")
	if len(diffs) != 2 || !strings.Contains(joined, "openapi.json") || !strings.Contains(joined, "manifest.json") {
		t.Fatalf("%q", diffs)
	}
}

func TestCheckReportsANewerStandardTag(t *testing.T) {
	dir := t.TempDir()
	specSrc := filepath.Join(dir, "in.json")
	specPath := filepath.Join(dir, "openapi.json")
	_ = os.WriteFile(specSrc, []byte(spec), 0o644)
	_ = run(specSrc, specPath)
	stdSrc, stdDest := filepath.Join(dir, "src"), filepath.Join(dir, "dest")
	_ = os.MkdirAll(stdSrc, 0o755)
	_ = os.MkdirAll(stdDest, 0o755)
	writeStandard(t, stdSrc, "1", map[string]string{"fixtures/a.json": "{}\n"})
	_, _ = syncStandard(stdSrc, stdDest)
	diffs, err := check(specSrc, specPath, stdSrc, stdDest, "v2")
	if err != nil || len(diffs) != 1 || !strings.Contains(diffs[0], "v2") {
		t.Fatalf("%q %v", diffs, err)
	}
}

func TestLatestStandardTagIsTheHighestNumber(t *testing.T) {
	out := strings.Join([]string{
		"aaa\trefs/tags/v1",
		"bbb\trefs/tags/v2",
		"ccc\trefs/tags/v10",
		"ddd\trefs/tags/v9",
		"eee\trefs/tags/v1.1",
		"fff\trefs/tags/nightly",
		"ggg\trefs/tags/v03x",
	}, "\n")
	if got := latestStandardTag(out); got != "v10" {
		t.Fatalf("%q", got)
	}
	if got := latestStandardTag("eee\trefs/tags/v1.1\nfff\trefs/tags/nightly\n"); got != "" {
		t.Fatalf("%q", got)
	}
	if got := latestStandardTag(""); got != "" {
		t.Fatalf("%q", got)
	}
}
