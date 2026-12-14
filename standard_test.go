package proofage

// The conformance runners of ProofAge SDK standard v1. The fixtures, schemas and shared
// paragraphs are vendored under testdata/sdk-standard by internal/cmd/syncspec; this file
// runs every case of every fixture, one handler per kind, and fails on a kind it does not
// know.

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io/fs"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"
	"testing"

	"github.com/ProofAge/go-sdk/signature"
)

const standardRoot = "testdata/sdk-standard"

// fixtureKind is a handler of one kind of fixture case. file is the whole fixture file,
// c the case.
type fixtureKind func(t testing.TB, file, c map[string]any)

// runners is the dispatch table: its keys are the union of the kinds in manifest.json,
// minus namedSkips. The Go SDK skips none (iter.Seq2 is available from Go 1.23, below the
// module's floor), so namedSkips is empty.
var runners = map[string]fixtureKind{
	"hmac.request":     runHMACRequest,
	"hmac.multipart":   runHMACMultipart,
	"hmac.timestamped": runHMACTimestamped,
	"hmac.webhook":     runHMACWebhook,
}

// namedSkips are kinds of a SHOULD feature that this SDK does not implement, listed in
// AGENTS.md. None.
var namedSkips = map[string]bool{}

// pendingKinds are kinds whose runner a later task of the work writes; the last task
// deletes this table.
var pendingKinds = map[string]bool{
	"error.response":     true,
	"error.transport":    true,
	"retry.sequence":     true,
	"pagination.iterate": true,
	"path.segment":       true,
	"webhook.verify":     true,
	"webhook.sign":       true,
}

type manifest struct {
	Standard string `json:"standard"`
	Files    map[string]struct {
		SHA256 string   `json:"sha256"`
		Kinds  []string `json:"kinds"`
	} `json:"files"`
}

func readStandardFile(t testing.TB, rel string) []byte {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(standardRoot, filepath.FromSlash(rel)))
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func loadManifest(t testing.TB) manifest {
	t.Helper()
	var m manifest
	if err := json.Unmarshal(readStandardFile(t, "manifest.json"), &m); err != nil {
		t.Fatal(err)
	}
	return m
}

// decodeJSONNumbers decodes with numbers kept as json.Number.
func decodeJSONNumbers(t testing.TB, data []byte) any {
	t.Helper()
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		t.Fatal(err)
	}
	return v
}

func loadFixture(t testing.TB, name string) map[string]any {
	t.Helper()
	m, ok := decodeJSONNumbers(t, readStandardFile(t, "fixtures/"+name)).(map[string]any)
	if !ok {
		t.Fatalf("%s is not an object", name)
	}
	return m
}

type fixtureCase struct {
	file string
	data map[string]any
	c    map[string]any
}

var hmacArrays = []string{"json", "multipart", "timestamped", "webhook"}

// fixtureCases loads every case of every fixture the manifest lists. hmac-vectors.json
// contributes its four arrays, every other file its "cases".
func fixtureCases(t testing.TB) []fixtureCase {
	t.Helper()
	m := loadManifest(t)
	files := make([]string, 0, len(m.Files))
	for rel := range m.Files {
		if strings.HasPrefix(rel, "fixtures/") {
			files = append(files, strings.TrimPrefix(rel, "fixtures/"))
		}
	}
	sort.Strings(files)
	var out []fixtureCase
	for _, name := range files {
		data := loadFixture(t, name)
		arrays := []string{"cases"}
		if name == "hmac-vectors.json" {
			arrays = hmacArrays
		}
		for _, key := range arrays {
			list, ok := data[key].([]any)
			if !ok {
				t.Fatalf("%s: %q is not an array", name, key)
			}
			for _, item := range list {
				c, ok := item.(map[string]any)
				if !ok {
					t.Fatalf("%s: a case in %q is not an object", name, key)
				}
				out = append(out, fixtureCase{file: name, data: data, c: c})
			}
		}
	}
	return out
}

// runCase dispatches a case on its kind and fails on a kind it does not know.
func runCase(t testing.TB, file, c map[string]any) {
	t.Helper()
	kind, _ := c["kind"].(string)
	if fn, ok := runners[kind]; ok {
		fn(t, file, c)
		return
	}
	if pendingKinds[kind] {
		t.Skip("runner pending: " + kind)
		return
	}
	t.Fatalf("unknown fixture kind %q", kind)
}

/* ------------------------------------------------------------------------
 * Accessors: a fixture that does not have the shape the standard promises is a
 * failure of the test, not a panic.
 * ---------------------------------------------------------------------- */

func fstr(t testing.TB, m map[string]any, key string) string {
	t.Helper()
	s, ok := m[key].(string)
	if !ok {
		t.Fatalf("%q is not a string in %v", key, m)
	}
	return s
}

func fmap(t testing.TB, m map[string]any, key string) map[string]any {
	t.Helper()
	v, ok := m[key].(map[string]any)
	if !ok {
		t.Fatalf("%q is not an object", key)
	}
	return v
}

func fint(t testing.TB, m map[string]any, key string) int64 {
	t.Helper()
	n, ok := m[key].(json.Number)
	if !ok {
		t.Fatalf("%q is not a number", key)
	}
	i, err := n.Int64()
	if err != nil {
		t.Fatalf("%q is not an integer: %v", key, err)
	}
	return i
}

func flist(t testing.TB, m map[string]any, key string) []any {
	t.Helper()
	v, ok := m[key].([]any)
	if !ok {
		t.Fatalf("%q is not an array", key)
	}
	return v
}

/* ------------------------------------------------------------------------
 * hmac.* runners
 * ---------------------------------------------------------------------- */

// normalizedVectorQuery runs a vector's raw query through url.ParseQuery (as a server would
// see it) and the package's own normaliser.
func normalizedVectorQuery(t testing.TB, c map[string]any) string {
	t.Helper()
	q, ok := c["query"].(string)
	if !ok {
		return ""
	}
	parsed, err := url.ParseQuery(q)
	if err != nil {
		t.Fatal(err)
	}
	m := map[string]string{}
	for k, vs := range parsed {
		m[k] = vs[0]
	}
	return signature.QueryString(m)
}

func vectorFileHashes(t testing.TB, c map[string]any) []string {
	t.Helper()
	var hashes []string
	for _, item := range flist(t, c, "files") {
		f, ok := item.(map[string]any)
		if !ok {
			t.Fatal("a file entry is not an object")
		}
		content, err := base64.StdEncoding.DecodeString(fstr(t, f, "content_base64"))
		if err != nil {
			t.Fatal(err)
		}
		h := signature.SHA256Hex(content)
		if h != fstr(t, f, "sha256") {
			t.Fatalf("SHA256Hex(%s) = %s, the fixture says %s", fstr(t, f, "filename"), h, fstr(t, f, "sha256"))
		}
		hashes = append(hashes, h)
	}
	return hashes
}

func assertCanonicalAndSignature(t testing.TB, file map[string]any, c map[string]any, canonical string) {
	t.Helper()
	if want := fstr(t, c, "canonical"); canonical != want {
		t.Fatalf("canonical:\n got %q\nwant %q", canonical, want)
	}
	if got, want := signature.HMACHex(fstr(t, file, "secret"), []byte(canonical)), fstr(t, c, "expected"); got != want {
		t.Fatalf("signature %s, want %s", got, want)
	}
}

func runHMACRequest(t testing.TB, file, c map[string]any) {
	t.Helper()
	got := signature.CanonicalJSON(fstr(t, c, "method"), fstr(t, c, "path"), normalizedVectorQuery(t, c), []byte(fstr(t, c, "body")), "")
	assertCanonicalAndSignature(t, file, c, got)
}

func runHMACMultipart(t testing.TB, file, c map[string]any) {
	t.Helper()
	got := signature.CanonicalMultipart(fstr(t, c, "method"), fstr(t, c, "path"), "", fmap(t, c, "fields"), vectorFileHashes(t, c), "")
	assertCanonicalAndSignature(t, file, c, got)
}

func runHMACTimestamped(t testing.TB, file, c map[string]any) {
	t.Helper()
	ts := fstr(t, c, "timestamp")
	var got string
	switch form := fstr(t, c, "form"); form {
	case "json":
		got = signature.CanonicalJSON(fstr(t, c, "method"), fstr(t, c, "path"), normalizedVectorQuery(t, c), []byte(fstr(t, c, "body")), ts)
	case "multipart":
		got = signature.CanonicalMultipart(fstr(t, c, "method"), fstr(t, c, "path"), "", fmap(t, c, "fields"), vectorFileHashes(t, c), ts)
	default:
		t.Fatalf("unknown form %q", form)
	}
	if !strings.HasPrefix(fstr(t, c, "canonical"), ts+".") {
		t.Fatalf("the canonical string does not start with the timestamp: %q", fstr(t, c, "canonical"))
	}
	assertCanonicalAndSignature(t, file, c, got)
}

func runHMACWebhook(t testing.TB, file, c map[string]any) {
	t.Helper()
	secret := fstr(t, file, "secret")
	ts := fint(t, c, "timestamp")
	payload := fstr(t, c, "payload")
	if got, want := signature.SignWebhook([]byte(payload), secret, ts), fstr(t, c, "expected"); got != want {
		t.Fatalf("SignWebhook = %s, want %s", got, want)
	}
	want, ok := c["expected_canonical"].(string)
	if !ok {
		return
	}
	canonical, ok := signature.CanonicalizeJSON([]byte(payload))
	if !ok || canonical == payload {
		t.Fatalf("canonical form = %q, %v; want a form that differs from the raw payload", canonical, ok)
	}
	if got := signature.SignWebhook([]byte(canonical), secret, ts); got != want {
		t.Fatalf("the canonical re-encoding signs to %s, want %s", got, want)
	}
}

/* ------------------------------------------------------------------------
 * Integrity of the vendored copy and of the runner
 * ---------------------------------------------------------------------- */

func TestStandardVendoredFilesMatchTheManifest(t *testing.T) {
	m := loadManifest(t)
	if len(m.Files) == 0 {
		t.Fatal("the manifest lists no files")
	}
	for rel, f := range m.Files {
		sum := sha256.Sum256(readStandardFile(t, rel))
		if got := hex.EncodeToString(sum[:]); got != f.SHA256 {
			t.Errorf("%s: sha256 %s, the manifest says %s", rel, got, f.SHA256)
		}
	}
	err := filepath.WalkDir(standardRoot, func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		rel, err := filepath.Rel(standardRoot, path)
		if err != nil {
			return err
		}
		rel = filepath.ToSlash(rel)
		if _, listed := m.Files[rel]; !listed && rel != "manifest.json" {
			t.Errorf("%s is vendored but the manifest does not list it", rel)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

func TestStandardManifestAndFixturesMatchTheirSchemas(t *testing.T) {
	check := func(name string, instance any, schemaRel string) {
		var schema map[string]any
		if err := json.Unmarshal(readStandardFile(t, schemaRel), &schema); err != nil {
			t.Fatal(err)
		}
		for _, e := range validateSchema(instance, schema, schema) {
			t.Errorf("%s against %s: %s", name, schemaRel, e)
		}
	}
	check("manifest.json", decodeJSONNumbers(t, readStandardFile(t, "manifest.json")), "schemas/manifest.schema.json")
	for rel := range loadManifest(t).Files {
		if name, ok := strings.CutPrefix(rel, "fixtures/"); ok {
			check(rel, decodeJSONNumbers(t, readStandardFile(t, rel)), "schemas/"+strings.TrimSuffix(name, ".json")+".schema.json")
		}
	}
}

func TestStandardIsVersion1(t *testing.T) {
	if v := loadManifest(t).Standard; v != "1" {
		t.Fatalf("the vendored manifest declares standard %q; these runners implement standard 1", v)
	}
	for name := range loadManifest(t).Files {
		if strings.HasPrefix(name, "fixtures/") {
			if v := fint(t, loadFixture(t, strings.TrimPrefix(name, "fixtures/")), "version"); v != 1 {
				t.Errorf("%s: version %d, the runners read version 1", name, v)
			}
		}
	}
}

func manifestKinds(t testing.TB) map[string]bool {
	t.Helper()
	kinds := map[string]bool{}
	for _, f := range loadManifest(t).Files {
		for _, k := range f.Kinds {
			kinds[k] = true
		}
	}
	return kinds
}

func TestStandardEveryKindHasARunnerOrIsPending(t *testing.T) {
	for kind := range manifestKinds(t) {
		_, handled := runners[kind]
		if !handled && !pendingKinds[kind] && !namedSkips[kind] {
			t.Errorf("kind %q has no runner, is not pending and is not a named skip", kind)
		}
		if handled && pendingKinds[kind] {
			t.Errorf("kind %q has a runner and is still listed as pending", kind)
		}
	}
	for kind := range runners {
		if !manifestKinds(t)[kind] {
			t.Errorf("the runner for %q handles a kind the manifest does not list", kind)
		}
	}
}

// recordingTB is a testing.TB that records a failure instead of failing the test, to
// show that the runner fails when it should.
type recordingTB struct {
	testing.TB
	mu       sync.Mutex
	failures []string
}

func (r *recordingTB) Helper() {}

func (r *recordingTB) record(format string, args ...any) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.failures = append(r.failures, fmt.Sprintf(format, args...))
}

func (r *recordingTB) Errorf(format string, args ...any) { r.record(format, args...) }
func (r *recordingTB) Fatalf(format string, args ...any) { r.record(format, args...); runtime.Goexit() }
func (r *recordingTB) Fatal(args ...any)                 { r.record("%s", fmt.Sprint(args...)); runtime.Goexit() }
func (r *recordingTB) Error(args ...any)                 { r.record("%s", fmt.Sprint(args...)) }
func (r *recordingTB) Skip(args ...any) {
	r.record("skipped: %s", fmt.Sprint(args...))
	runtime.Goexit()
}

// failuresOf runs fn on a recording TB in its own goroutine (Goexit ends it) and returns
// what it reported.
func failuresOf(fn func(t testing.TB)) []string {
	r := &recordingTB{}
	done := make(chan struct{})
	go func() {
		defer close(done)
		fn(r)
	}()
	<-done
	return r.failures
}

// TestStandardAnUnknownKindFails is the required test of the standard: the made-up case
// x.unknown-kind must fail the run.
func TestStandardAnUnknownKindFails(t *testing.T) {
	failures := failuresOf(func(tb testing.TB) {
		runCase(tb, map[string]any{}, map[string]any{"kind": "x.unknown-kind", "name": "unknown kind"})
	})
	if len(failures) != 1 || !strings.Contains(failures[0], `unknown fixture kind "x.unknown-kind"`) {
		t.Fatalf("the run did not fail on an unknown kind: %q", failures)
	}
	if manifestKinds(t)["x.unknown-kind"] || runners["x.unknown-kind"] != nil {
		t.Fatal("x.unknown-kind is reserved for this test and no fixture or runner may use it")
	}
}

func TestStandardGitattributesPinTheBytes(t *testing.T) {
	data, err := os.ReadFile(".gitattributes")
	if err != nil {
		t.Fatal(err)
	}
	have := map[string]bool{}
	for _, line := range strings.Split(strings.ReplaceAll(string(data), "\r\n", "\n"), "\n") {
		have[strings.TrimSpace(line)] = true
	}
	for _, want := range []string{
		"testdata/sdk-standard/** -text",
		"AGENTS.md text eol=lf",
		"facts_gen.go text eol=lf",
	} {
		if !have[want] {
			t.Errorf(".gitattributes lacks the line %q: a Windows checkout would rewrite those bytes", want)
		}
	}
}

func TestStandardCases(t *testing.T) {
	cases := fixtureCases(t)
	if len(cases) == 0 {
		t.Fatal("no fixture cases")
	}
	for _, fc := range cases {
		name, _ := fc.c["name"].(string)
		t.Run(fc.file+"/"+name, func(t *testing.T) { runCase(t, fc.data, fc.c) })
	}
}

func TestSchemaValidatorRejectsWhatItShould(t *testing.T) {
	var schema map[string]any
	if err := json.Unmarshal(readStandardFile(t, "schemas/manifest.schema.json"), &schema); err != nil {
		t.Fatal(err)
	}
	for name, doc := range map[string]string{
		"extra key":     `{"standard":"1","files":{},"x":1}`,
		"missing files": `{"standard":"1"}`,
		"bad version":   `{"standard":"v1","files":{}}`,
		"short sha256":  `{"standard":"1","files":{"a":{"sha256":"abc"}}}`,
		"empty kind":    `{"standard":"1","files":{"a":{"sha256":"` + strings.Repeat("a", 64) + `","kinds":[""]}}}`,
		"not an object": `[]`,
	} {
		if errs := validateSchema(decodeJSONNumbers(t, []byte(doc)), schema, schema); len(errs) == 0 {
			t.Errorf("%s: accepted", name)
		}
	}
	if errs := validateSchema(map[string]any{"a": json.Number("1")}, map[string]any{"minimum": json.Number("1"), "x-unknown": true}, nil); len(errs) == 0 || !strings.Contains(errs[0], "x-unknown") {
		t.Errorf("an unsupported keyword was not reported: %v", errs)
	}
}
