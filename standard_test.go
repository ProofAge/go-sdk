package proofage

// The conformance runners of ProofAge SDK standard v1. The fixtures, schemas and shared
// paragraphs are vendored under testdata/sdk-standard by internal/cmd/syncspec; this file
// runs every case of every fixture, one handler per kind, and fails on a kind it does not
// know.

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ProofAge/go-sdk/proofagetest"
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
	"hmac.request":       runHMACRequest,
	"hmac.multipart":     runHMACMultipart,
	"hmac.timestamped":   runHMACTimestamped,
	"hmac.webhook":       runHMACWebhook,
	"error.response":     runErrorResponse,
	"error.transport":    runErrorTransport,
	"webhook.verify":     runWebhookVerify,
	"webhook.sign":       runWebhookSign,
	"retry.sequence":     runRetrySequence,
	"path.segment":       runPathSegment,
	"pagination.iterate": runPaginationIterate,
}

// namedSkips are kinds of a SHOULD feature that this SDK does not implement, listed in
// AGENTS.md. None.
var namedSkips = map[string]bool{}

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

// TestStandardDispatchTableIsTheManifestKindsMinusNamedSkips is the dispatch rule of the
// standard: the table's keys are exactly the union of the manifest's kinds minus the
// named skips, so no kind is silently left out and no handler is for a kind that is not there.
func TestStandardDispatchTableIsTheManifestKindsMinusNamedSkips(t *testing.T) {
	want := map[string]bool{}
	for kind := range manifestKinds(t) {
		if !namedSkips[kind] {
			want[kind] = true
		}
	}
	have := map[string]bool{}
	for kind := range runners {
		have[kind] = true
	}
	if !reflect.DeepEqual(have, want) {
		t.Fatalf("the dispatch table handles %v, the manifest (minus named skips) lists %v", sortedKeys(have), sortedKeys(want))
	}
	for kind := range namedSkips {
		if !manifestKinds(t)[kind] {
			t.Errorf("the named skip %q is not a kind of the manifest", kind)
		}
	}
}

func sortedKeys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func TestStandardNoCaseIsSkipped(t *testing.T) {
	for _, fc := range fixtureCases(t) {
		kind, _ := fc.c["kind"].(string)
		if _, ok := runners[kind]; !ok {
			t.Errorf("%s: %v has no runner", fc.file, fc.c["name"])
		}
	}
}

func TestStandardAgentsMDContainsTheSharedParagraphs(t *testing.T) {
	agents, err := os.ReadFile("AGENTS.md")
	if err != nil {
		t.Fatal(err)
	}
	for rel := range loadManifest(t).Files {
		if !strings.HasPrefix(rel, "shared/") {
			continue
		}
		text := strings.TrimSuffix(string(readStandardFile(t, rel)), "\n")
		if text == "" || !strings.Contains(string(agents), text) {
			t.Errorf("AGENTS.md does not contain %s as one unbroken run of characters", rel)
		}
	}
}

func TestStandardVersionIsDeclared(t *testing.T) {
	version := loadManifest(t).Standard
	for _, name := range []string{"README.md", "AGENTS.md"} {
		data, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		sentence := "Implements ProofAge SDK standard v" + version
		link := "https://github.com/ProofAge/sdk-standard/tree/v" + version
		if !strings.Contains(string(data), sentence) || !strings.Contains(string(data), link) {
			t.Errorf("%s does not declare %q with a link to %s", name, sentence, link)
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

func (r *recordingTB) record(format string, args ...any) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.failures = append(r.failures, fmt.Sprintf(format, args...))
}

// Every method of testing.TB is implemented, so a runner that calls one cannot reach the
// nil interface that is embedded only for TB's unexported method.
func (r *recordingTB) Helper()                           {}
func (r *recordingTB) Name() string                      { return "recordingTB" }
func (r *recordingTB) Cleanup(func())                    {}
func (r *recordingTB) Log(args ...any)                   {}
func (r *recordingTB) Logf(format string, args ...any)   {}
func (r *recordingTB) Attr(key, value string)            {}
func (r *recordingTB) Output() io.Writer                 { return io.Discard }
func (r *recordingTB) Context() context.Context          { return context.Background() }
func (r *recordingTB) Setenv(key, value string)          {}
func (r *recordingTB) Chdir(dir string)                  {}
func (r *recordingTB) TempDir() string                   { return os.TempDir() }
func (r *recordingTB) Failed() bool                      { r.mu.Lock(); defer r.mu.Unlock(); return len(r.failures) > 0 }
func (r *recordingTB) Skipped() bool                     { return false }
func (r *recordingTB) Fail()                             { r.record("Fail called") }
func (r *recordingTB) FailNow()                          { r.record("FailNow called"); runtime.Goexit() }
func (r *recordingTB) Errorf(format string, args ...any) { r.record(format, args...) }
func (r *recordingTB) Fatalf(format string, args ...any) { r.record(format, args...); runtime.Goexit() }
func (r *recordingTB) Fatal(args ...any)                 { r.record("%s", fmt.Sprint(args...)); runtime.Goexit() }
func (r *recordingTB) Error(args ...any)                 { r.record("%s", fmt.Sprint(args...)) }
func (r *recordingTB) Skip(args ...any) {
	r.record("skipped: %s", fmt.Sprint(args...))
	runtime.Goexit()
}
func (r *recordingTB) Skipf(format string, args ...any) {
	r.record("skipped: "+format, args...)
	runtime.Goexit()
}
func (r *recordingTB) SkipNow() { r.record("skipped"); runtime.Goexit() }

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

/* ------------------------------------------------------------------------
 * A client over a scripted transport, on the fixture clock
 * ---------------------------------------------------------------------- */

const (
	fixtureClock  = 1795049078
	fixtureSecret = "vector-secret-2026"
)

// fixtureClient builds a client with the fixture secret over a scripted transport and a
// fake clock that starts at the fixture clock and moves only when the SDK sleeps.
func fixtureClient(t testing.TB, cfg Config, steps ...step) (*Client, *scriptTransport, *fakeTime) {
	t.Helper()
	tr := &scriptTransport{steps: steps}
	ft := &fakeTime{now: time.Unix(fixtureClock, 0)}
	cfg.APIKey = testAPIKey
	if cfg.SecretKey == "" {
		cfg.SecretKey = fixtureSecret
	}
	cfg.HTTPClient = &http.Client{Transport: tr}
	cfg.Clock = ft.Now
	c, err := NewClient(cfg)
	if err != nil {
		t.Fatal(err)
	}
	c.core.sleep = ft.Sleep
	return c, tr, ft
}

// responseStep turns the fixture's {"status", "headers", "body"} into a scripted answer.
func responseStep(t testing.TB, resp map[string]any) step {
	t.Helper()
	var headers []string
	for k, v := range fmap(t, resp, "headers") {
		headers = append(headers, k, fmt.Sprint(v))
	}
	return respondFresh(int(fint(t, resp, "status")), fstr(t, resp, "body"), headers...)
}

// timeoutError is a transport error that may have reached the server: a timeout.
type timeoutError struct{}

func (timeoutError) Error() string   { return "i/o timeout" }
func (timeoutError) Timeout() bool   { return true }
func (timeoutError) Temporary() bool { return true }

// transportErrorFor is the error of a fixture's {"transport": "not_sent" | "sent"}.
func transportErrorFor(t testing.TB, kind string) error {
	t.Helper()
	switch kind {
	case "not_sent":
		return &net.OpError{Op: "dial", Net: "tcp", Err: errors.New("connection refused")}
	case "sent":
		return timeoutError{}
	}
	t.Fatalf("unknown transport %q", kind)
	return nil
}

/* ------------------------------------------------------------------------
 * error.* runners
 * ---------------------------------------------------------------------- */

var errorKindSentinels = map[string]error{
	"bad_request":      ErrBadRequest,
	"authentication":   ErrAuthentication,
	"payment_required": ErrPaymentRequired,
	"permission":       ErrPermissionDenied,
	"not_found":        ErrNotFound,
	"conflict":         ErrConflict,
	"validation":       ErrValidation,
	"rate_limit":       ErrRateLimited,
	"server":           ErrServer,
}

// assertErrorKind checks err against a fixture's error expectation: its kind, which also
// descends from the base, and the status, code, retry_after and field_errors it carries
// when the expectation gives them.
func assertErrorKind(t testing.TB, err error, expect map[string]any) {
	t.Helper()
	kind := fstr(t, expect, "error_kind")
	if err == nil {
		t.Fatalf("no error, want a %s error", kind)
	}
	if !errors.Is(err, ErrProofAge) {
		t.Fatalf("the error does not descend from the base: %T %v", err, err)
	}
	var (
		apiErr *APIError
		code   string
	)
	switch kind {
	case "network":
		var te *TransportError
		if !errors.As(err, &te) || errors.Unwrap(te) == nil {
			t.Fatalf("want a network error that keeps its cause, got %T %v", err, err)
		}
	case "webhook_verification":
		var we *WebhookError
		if !errors.As(err, &we) {
			t.Fatalf("want a webhook verification error, got %T %v", err, err)
		}
		code = we.Code
	case "base":
		if !errors.As(err, &apiErr) {
			t.Fatalf("want the base API error, got %T %v", err, err)
		}
		for name, sentinel := range errorKindSentinels {
			if errors.Is(err, sentinel) {
				t.Fatalf("a base error must carry no narrower kind, but it matches %s", name)
			}
		}
		code = apiErr.Code
	default:
		want, known := errorKindSentinels[kind]
		if !known {
			t.Fatalf("unknown error_kind %q", kind)
		}
		for name, sentinel := range errorKindSentinels {
			if errors.Is(err, sentinel) != (sentinel == want) {
				t.Fatalf("a %s error: matches %s = %v", kind, name, !(sentinel == want))
			}
		}
		if !errors.As(err, &apiErr) {
			t.Fatalf("want an *APIError, got %T %v", err, err)
		}
		code = apiErr.Code
	}
	if want, has := expect["status"]; has && want != nil {
		if apiErr == nil || int64(apiErr.StatusCode) != fint(t, expect, "status") {
			t.Fatalf("status: got %v, want %v", apiErr, want)
		}
	}
	if want, has := expect["code"]; has {
		wantCode, _ := want.(string) // null is an empty code
		if code != wantCode {
			t.Fatalf("code %q, want %q", code, wantCode)
		}
	}
	if want, has := expect["retry_after"]; has {
		var seconds int64
		if want != nil {
			seconds = fint(t, expect, "retry_after")
		}
		if apiErr == nil || apiErr.RetryAfter != time.Duration(seconds)*time.Second {
			t.Fatalf("retry_after: got %v, want %d s", apiErr, seconds)
		}
	}
	if want, has := expect["field_errors"]; has {
		wanted := map[string][]string{}
		for field, msgs := range want.(map[string]any) {
			for _, m := range msgs.([]any) {
				wanted[field] = append(wanted[field], m.(string))
			}
		}
		if apiErr == nil || !reflect.DeepEqual(apiErr.ValidationErrors, wanted) {
			t.Fatalf("field_errors: got %v, want %v", apiErr, wanted)
		}
	}
}

// errorsOperation checks the file-level call every errors.json case goes through.
func errorsCall(t testing.TB, file map[string]any, c *Client) error {
	t.Helper()
	if fstr(t, file, "operation") != "getVerification" {
		t.Fatalf("unknown operation %q", file["operation"])
	}
	_, err := c.Verifications.Get(context.Background(), fstr(t, fmap(t, file, "args"), "verification"))
	return err
}

func runErrorResponse(t testing.TB, file, c map[string]any) {
	t.Helper()
	client, _, _ := fixtureClient(t, Config{RetryAttempts: 1}, responseStep(t, fmap(t, c, "response")))
	assertErrorKind(t, errorsCall(t, file, client), fmap(t, c, "expect"))
}

func runErrorTransport(t testing.TB, file, c map[string]any) {
	t.Helper()
	client, _, _ := fixtureClient(t, Config{RetryAttempts: 1}, failWith(transportErrorFor(t, fstr(t, c, "transport"))))
	assertErrorKind(t, errorsCall(t, file, client), fmap(t, c, "expect"))
}

/* ------------------------------------------------------------------------
 * webhook.* runners
 * ---------------------------------------------------------------------- */

func runWebhookVerify(t testing.TB, file, c map[string]any) {
	t.Helper()
	tolerance := fint(t, file, "tolerance")
	if _, has := c["tolerance"]; has {
		tolerance = fint(t, c, "tolerance")
	}
	header := http.Header{}
	for name, value := range fmap(t, c, "headers") {
		header.Set(name, fmt.Sprint(value))
	}
	now := time.Unix(fint(t, c, "now"), 0)
	ev, err := VerifyWebhook([]byte(fstr(t, c, "body")), header, WebhookOptions{
		APIKey:    fstr(t, file, "api_key"),
		SecretKey: fstr(t, file, "secret"),
		Tolerance: time.Duration(tolerance) * time.Second,
		Now:       func() time.Time { return now },
	})
	expect := fmap(t, c, "expect")
	if valid, _ := expect["valid"].(bool); !valid {
		assertErrorKind(t, err, map[string]any{"error_kind": "webhook_verification", "code": expect["code"]})
		return
	}
	if err != nil {
		t.Fatalf("a valid webhook was refused: %v", err)
	}
	want := fmap(t, expect, "event")
	if ev.VerificationID != fstr(t, want, "verification_id") || ev.Event != fstr(t, want, "event") || string(ev.Status) != fstr(t, want, "status") {
		t.Fatalf("event %+v, want %v", ev, want)
	}
	if wantReason, ok := want["reason"].(string); ok {
		if ev.Reason == nil || *ev.Reason != wantReason {
			t.Fatalf("reason %v, want %q", ev.Reason, wantReason)
		}
	} else if ev.Reason != nil {
		t.Fatalf("reason %q, want none", *ev.Reason)
	}
	wantDelivery, _ := want["delivery_id"].(string) // null reads as empty
	if ev.DeliveryID != wantDelivery {
		t.Fatalf("delivery id %q, want %q", ev.DeliveryID, wantDelivery)
	}
	if unknown, ok := expect["unknown"].([]any); ok {
		for _, field := range unknown {
			switch field {
			case "status":
				if ev.Status.IsFinal() || ev.Status.IsApproved() || ev.Status.NeedsResubmission() {
					t.Fatalf("the unknown status %q reads as known", ev.Status)
				}
			case "reason":
				if _, found := ev.ReasonInfo(); found {
					t.Fatalf("the unknown reason %q was looked up", *ev.Reason)
				}
			case "event":
				if ev.Event == "" {
					t.Fatal("the unknown event is not kept as a string")
				}
			default:
				t.Fatalf("unknown field %q in expect.unknown", field)
			}
		}
	}
}

func runWebhookSign(t testing.TB, file, c map[string]any) {
	t.Helper()
	secret, apiKey := fstr(t, file, "secret"), fstr(t, file, "api_key")
	payload := fmap(t, c, "payload")
	ts := fint(t, c, "timestamp")
	deliveryID, _ := c["delivery_id"].(string)
	hook, err := proofagetest.SignedWebhook(payload, proofagetest.Options{
		APIKey: apiKey, SecretKey: secret, Timestamp: time.Unix(ts, 0), DeliveryID: deliveryID,
	})
	if err != nil {
		t.Fatal(err)
	}
	if got := decodeJSONNumbers(t, hook.Body); !reflect.DeepEqual(got, any(payload)) {
		t.Fatalf("the body does not decode to the payload: %s", hook.Body)
	}
	if got, want := hook.Header.Get("X-HMAC-Signature"), signature.HMACHex(secret, []byte(fmt.Sprintf("%d.", ts)+string(hook.Body))); got != want {
		t.Fatalf("X-HMAC-Signature %s, want %s", got, want)
	}
	if hook.Header.Get("X-Timestamp") != fmt.Sprint(ts) || hook.Header.Get("X-Auth-Client") != apiKey {
		t.Fatalf("headers %v", hook.Header)
	}
	got := hook.Header.Get("X-ProofAge-Webhook-Delivery-Id")
	if deliveryID != "" && got != deliveryID || got == "" {
		t.Fatalf("delivery id %q, given %q", got, deliveryID)
	}
	ev, err := VerifyWebhook(hook.Body, hook.Header, WebhookOptions{
		APIKey: apiKey, SecretKey: secret, Now: func() time.Time { return time.Unix(ts, 0) },
	})
	if err != nil {
		t.Fatalf("the SDK's own verify refuses the helper's webhook: %v", err)
	}
	if ev.DeliveryID != got {
		t.Fatalf("the event's delivery id %q, the header %q", ev.DeliveryID, got)
	}
}

/* ------------------------------------------------------------------------
 * Operations by their OpenAPI id
 * ---------------------------------------------------------------------- */

func argString(t testing.TB, args map[string]any, name string) string {
	t.Helper()
	s, ok := args[name].(string)
	if !ok {
		t.Fatalf("the operation needs the argument %q: %v", name, args)
	}
	return s
}

// callOperation makes the call a fixture names. A required argument the fixture does not
// give gets a valid value of the runner's choice.
func callOperation(t testing.TB, ctx context.Context, c *Client, op string, args map[string]any, idempotencyKey string) error {
	t.Helper()
	var opts []RequestOption
	if idempotencyKey != "" {
		opts = append(opts, WithIdempotencyKey(idempotencyKey))
	}
	switch op {
	case "getVerification":
		_, err := c.Verifications.Get(ctx, argString(t, args, "verification"))
		return err
	case "createVerification":
		_, err := c.Verifications.Create(ctx, CreateVerificationParams{}, opts...)
		return err
	case "submitVerification":
		return c.Verifications.Submit(ctx, argString(t, args, "verification"))
	case "deleteWebhookSubscription":
		return c.WebhookSubscriptions.Delete(ctx, argString(t, args, "subscription"))
	case "erasePersonalData":
		_, err := c.Verifications.ErasePersonalData(ctx, argString(t, args, "verification"), ErasePersonalDataParams{ReasonCode: ErasureTestData})
		return err
	case "downloadVerificationMedia":
		body, err := c.Verifications.DownloadMedia(ctx, argString(t, args, "verification"), argString(t, args, "media"))
		if err == nil {
			_, _ = io.Copy(io.Discard, body)
			_ = body.Close()
		}
		return err
	}
	t.Fatalf("unknown operation %q", op)
	return nil
}

/* ------------------------------------------------------------------------
 * retry.sequence
 * ---------------------------------------------------------------------- */

// gapLog records, per gap between two requests, the sum of the sleeps in it.
type gapLog struct {
	mu   sync.Mutex
	gaps []time.Duration // gaps[i] is the sleep after request i and before request i+1 (or the end)
}

func (g *gapLog) request() {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.gaps = append(g.gaps, 0)
}

func (g *gapLog) sleep(d time.Duration) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if len(g.gaps) > 0 {
		g.gaps[len(g.gaps)-1] += d
	}
}

func (g *gapLog) all() []time.Duration {
	g.mu.Lock()
	defer g.mu.Unlock()
	return append([]time.Duration(nil), g.gaps...)
}

// startsUncountedResend reports whether a scripted answer is a 401 the SDK resends once
// without counting it as an attempt.
func startsUncountedResend(t testing.TB, st map[string]any) bool {
	t.Helper()
	resp, ok := st["response"].(map[string]any)
	if !ok || fint(t, resp, "status") != 401 {
		return false
	}
	code := parseErrorBody([]byte(fstr(t, resp, "body"))).code()
	return code == codeReplayedRequest || code == codeTimestampOutOfRange
}

func runRetrySequence(t testing.TB, file, c map[string]any) {
	t.Helper()
	defaults := fmap(t, file, "defaults")
	maxAttempts, capSeconds := fint(t, defaults, "max_attempts"), fint(t, defaults, "retry_after_cap")
	if cfg, ok := c["config"].(map[string]any); ok {
		if _, has := cfg["max_attempts"]; has {
			maxAttempts = fint(t, cfg, "max_attempts")
		}
		if _, has := cfg["retry_after_cap"]; has {
			capSeconds = fint(t, cfg, "retry_after_cap")
		}
	}
	op := fstr(t, c, "operation")
	operation := fmap(t, fmap(t, file, "operations"), op)
	keyed, _ := operation["keyed"].(bool)
	caseKey, _ := c["idempotency_key"].(string)

	log := &gapLog{}
	var steps []step
	rawSteps := flist(t, c, "steps")
	for _, raw := range rawSteps {
		st, ok := raw.(map[string]any)
		if !ok {
			t.Fatal("a step is not an object")
		}
		var inner step
		switch {
		case st["response"] != nil:
			inner = responseStep(t, fmap(t, st, "response"))
		case st["success"] != nil:
			inner = responseStep(t, fmap(t, operation, "success"))
		case st["transport"] != nil:
			inner = failWith(transportErrorFor(t, fstr(t, st, "transport")))
		default:
			t.Fatalf("unknown step %v", st)
		}
		steps = append(steps, step{fn: func(r *http.Request) (*http.Response, error) {
			log.request()
			if inner.err != nil {
				return nil, inner.err
			}
			return inner.fn(r)
		}})
	}
	client, tr, ft := fixtureClient(t, Config{RetryAttempts: int(maxAttempts), RetryAfterCap: time.Duration(capSeconds) * time.Second}, steps...)
	client.core.sleep = func(ctx context.Context, d time.Duration) error {
		if err := ft.Sleep(ctx, d); err != nil {
			return err
		}
		log.sleep(d)
		return nil
	}

	err := callOperation(t, context.Background(), client, op, fmap(t, operation, "args"), caseKey)
	expect := fmap(t, c, "expect")
	seen := tr.Seen()

	if int64(len(seen)) != fint(t, expect, "attempts") {
		t.Fatalf("%d requests, want %d", len(seen), fint(t, expect, "attempts"))
	}
	// The recorded wait of a gap is the sum of all sleeps between two requests. The gap after
	// an answer that starts an uncounted resend is not compared; none follows the last request.
	gaps := log.all()
	if len(gaps) != len(seen) {
		t.Fatalf("%d gaps for %d requests", len(gaps), len(seen))
	}
	if gaps[len(gaps)-1] != 0 {
		t.Fatalf("the SDK slept %v after its last request", gaps[len(gaps)-1])
	}
	var counted []time.Duration
	for i := 0; i < len(gaps)-1; i++ {
		if st, ok := rawSteps[i].(map[string]any); ok && startsUncountedResend(t, st) {
			continue
		}
		counted = append(counted, gaps[i])
	}
	waits := flist(t, expect, "waits")
	if len(counted) != len(waits) {
		t.Fatalf("waits %v, want %v", counted, waits)
	}
	isRead := fstr(t, operation, "method") == "GET"
	for i, want := range waits {
		got := counted[i]
		if s, ok := want.(string); ok {
			if s != "backoff" || got <= 0 {
				t.Fatalf("wait %d: %v, want a backoff above zero", i, got)
			}
			continue
		}
		n, err := want.(json.Number).Int64()
		if err != nil {
			t.Fatal(err)
		}
		exact := time.Duration(n) * time.Second
		if isRead && got != exact || !isRead && (got < exact || got > exact+1100*time.Millisecond) {
			t.Fatalf("wait %d: %v, want %v (a read waits exactly, another method up to 1.1 s more)", i, got, exact)
		}
	}

	outcome := fmap(t, expect, "outcome")
	if fstr(t, outcome, "result") == "success" {
		if err != nil {
			t.Fatalf("want success, got %v", err)
		}
	} else {
		assertErrorKind(t, err, outcome)
	}

	var lastTimestamp int64
	var firstKey string
	for i, r := range seen {
		if r.Header.Get("X-HMAC-Signature") == "" {
			t.Fatalf("request %d is not signed", i)
		}
		ts, perr := strconv.ParseInt(r.Header.Get("X-Timestamp"), 10, 64)
		if perr != nil || ts <= lastTimestamp {
			t.Fatalf("request %d: X-Timestamp %q is not later than the one before (%d)", i, r.Header.Get("X-Timestamp"), lastTimestamp)
		}
		lastTimestamp = ts
		key := r.Header.Get("Idempotency-Key")
		switch {
		case !keyed && key != "":
			t.Fatalf("request %d carries an Idempotency-Key on an operation that has none", i)
		case keyed && key == "":
			t.Fatalf("request %d has no Idempotency-Key", i)
		case keyed && caseKey != "" && key != caseKey:
			t.Fatalf("request %d: key %q, want %q", i, key, caseKey)
		case keyed && i == 0:
			firstKey = key
		case keyed && key != firstKey:
			t.Fatalf("request %d: key %q changed from %q", i, key, firstKey)
		}
	}
}

/* ------------------------------------------------------------------------
 * path.segment
 * ---------------------------------------------------------------------- */

func runPathSegment(t testing.TB, file, c map[string]any) {
	t.Helper()
	op := fstr(t, c, "operation")
	operation := fmap(t, fmap(t, file, "operations"), op)
	method := fstr(t, operation, "method")
	var success step
	switch op {
	case "getVerification":
		success = respondFresh(200, verificationJSON)
	case "downloadVerificationMedia":
		success = respondFresh(200, "image-bytes", "Content-Type", "image/jpeg")
	case "deleteWebhookSubscription":
		success = respondFresh(204, "")
	default:
		success = respondFresh(200, "")
	}
	secret := fstr(t, file, "secret")
	client, tr, _ := fixtureClient(t, Config{RetryAttempts: 1, SecretKey: secret}, success)
	err := callOperation(t, context.Background(), client, op, fmap(t, c, "args"), "")
	expect := fmap(t, c, "expect")
	seen := tr.Seen()

	if rejected, _ := expect["rejected"].(bool); rejected {
		var cfgErr *ConfigError
		if !errors.As(err, &cfgErr) || !errors.Is(err, ErrProofAge) {
			t.Fatalf("want the SDK's argument error, got %T %v", err, err)
		}
		if len(seen) != 0 {
			t.Fatalf("%d requests were sent for a refused id", len(seen))
		}
		return
	}
	// This SDK encodes every id, so it sends every case, those that may be refused included.
	if err != nil {
		t.Fatalf("the call failed: %v", err)
	}
	if len(seen) != 1 {
		t.Fatalf("%d requests, want 1", len(seen))
	}
	r := seen[0]
	if want := fstr(t, expect, "path"); r.RequestURI != want {
		t.Fatalf("path %q, want %q", r.RequestURI, want)
	}
	canonical := r.Header.Get("X-Timestamp") + "." + method + r.RequestURI
	if got, want := r.Header.Get("X-HMAC-Signature"), signature.HMACHex(secret, []byte(canonical)); got != want {
		t.Fatalf("the signature is not over the path that was sent: %s, want %s", got, want)
	}
	if r.Method != method {
		t.Fatalf("method %s, want %s", r.Method, method)
	}
}

/* ------------------------------------------------------------------------
 * pagination.iterate
 * ---------------------------------------------------------------------- */

// decodedQuery reads a raw query the way the standard compares it: percent-decoded, with
// "+" a literal plus (this is not form decoding).
func decodedQuery(t testing.TB, raw string) map[string]string {
	t.Helper()
	out := map[string]string{}
	if raw == "" {
		return out
	}
	for _, pair := range strings.Split(raw, "&") {
		name, value, _ := strings.Cut(pair, "=")
		n, err1 := url.PathUnescape(name)
		v, err2 := url.PathUnescape(value)
		if err1 != nil || err2 != nil {
			t.Fatalf("the query %q does not decode", raw)
		}
		out[n] = v
	}
	return out
}

func runPaginationIterate(t testing.TB, file, c map[string]any) {
	t.Helper()
	template := fmap(t, file, "item_template")
	var pages []step
	for _, raw := range flist(t, c, "pages") {
		page, _ := raw.(map[string]any)
		items := []any{}
		for _, id := range flist(t, page, "ids") {
			item := map[string]any{}
			for k, v := range template {
				item[k] = v
			}
			item["id"] = id
			items = append(items, item)
		}
		body, err := json.Marshal(map[string]any{"data": items, "next_cursor": page["next_cursor"]})
		if err != nil {
			t.Fatal(err)
		}
		pages = append(pages, respondFresh(200, string(body)))
	}
	client, tr, _ := fixtureClient(t, Config{}, pages...)

	var params ListVerificationsParams
	for name, v := range fmap(t, c, "params") {
		value, _ := v.(string)
		switch name {
		case "status":
			params.Status = []VerificationStatus{VerificationStatus(value)}
		case "external_id":
			params.ExternalID = value
		case "limit":
			n, err := strconv.Atoi(value)
			if err != nil {
				t.Fatal(err)
			}
			params.Limit = n
		default:
			t.Fatalf("unknown pagination param %q", name)
		}
	}
	take := -1
	if c["take"] != nil {
		take = int(fint(t, c, "take"))
	}
	var ids []string
	seq := client.Verifications.All(context.Background(), params)
	if take != 0 { // take 0 reads nothing: the sequence is made but not ranged over
		for v, err := range seq {
			if err != nil {
				t.Fatal(err)
			}
			ids = append(ids, v.ID)
			if take > 0 && len(ids) == take {
				break
			}
		}
	}
	expect := fmap(t, c, "expect")
	var wantIDs []string
	for _, id := range flist(t, expect, "ids") {
		wantIDs = append(wantIDs, id.(string))
	}
	if !reflect.DeepEqual(ids, wantIDs) && !(len(ids) == 0 && len(wantIDs) == 0) {
		t.Fatalf("ids %v, want %v", ids, wantIDs)
	}
	queries := flist(t, expect, "queries")
	seen := tr.Seen()
	if len(seen) != len(queries) {
		t.Fatalf("%d requests, want %d", len(seen), len(queries))
	}
	for i, r := range seen {
		_, raw, _ := strings.Cut(r.RequestURI, "?")
		want := map[string]string{}
		for k, v := range queries[i].(map[string]any) {
			want[k] = v.(string)
		}
		if got := decodedQuery(t, raw); !reflect.DeepEqual(got, want) {
			t.Fatalf("request %d: query %v, want %v", i, got, want)
		}
	}
}
