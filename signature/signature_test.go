package signature_test

import (
	"errors"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/ProofAge/go-sdk/signature"
)

func TestPackageImportsNoNetPackages(t *testing.T) {
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		parsed, err := parser.ParseFile(token.NewFileSet(), f, nil, parser.ImportsOnly)
		if err != nil {
			t.Fatal(err)
		}
		for _, imp := range parsed.Imports {
			path, _ := strconv.Unquote(imp.Path.Value)
			if strings.HasPrefix(path, "net") || strings.HasPrefix(path, "encoding/json") || path == "os" {
				t.Errorf("%s imports %q", f, path)
			}
		}
	}
	if _, err := os.Stat("../go.mod"); err != nil {
		t.Fatal(err)
	}
}

func TestQueryString(t *testing.T) {
	got := signature.QueryString(map[string]string{
		"status": "approved,pending", "limit": "10", "empty": "", "q": "a b*(!)'~",
	})
	want := "limit=10&q=a%20b%2A%28%21%29%27~&status=approved%2Cpending"
	if got != want {
		t.Fatalf("got %q want %q", got, want)
	}
	if signature.QueryString(nil) != "" || signature.QueryString(map[string]string{"a": ""}) != "" {
		t.Fatal("expected empty query")
	}
}

func TestCanonicalMultipartScalarsAndSlices(t *testing.T) {
	got := signature.CanonicalMultipart("post", "/v1/x", "a=1", map[string]any{
		"b": true, "a": false, "n": 12, "f": 1.5, "skip": nil, "l": []any{"x", "y"},
	}, []string{"bb", "aa"}, "100")
	want := "100.POST/v1/x?a=1\na=0&b=1&f=1.5&l%5B0%5D=x&l%5B1%5D=y&n=12\naa,bb"
	if got != want {
		t.Fatalf("got %q want %q", got, want)
	}
}

const (
	testKey    = "pk_test"
	testSecret = "sk_test_secret_key"
)

var testNow = time.Unix(1_800_000_000, 0)

func opts() signature.WebhookOptions {
	return signature.WebhookOptions{APIKey: testKey, SecretKey: testSecret, Now: func() time.Time { return testNow }}
}

func signed(body string, ts int64) (sig, tsHeader string) {
	return signature.SignWebhook([]byte(body), testSecret, ts), strconv.FormatInt(ts, 10)
}

func wantCode(t *testing.T, err error, code string, status int) {
	t.Helper()
	var we *signature.WebhookError
	if !errors.As(err, &we) {
		t.Fatalf("err = %v, want *WebhookError %s", err, code)
	}
	if we.Code != code || we.HTTPStatus != status {
		t.Fatalf("got %s/%d, want %s/%d", we.Code, we.HTTPStatus, code, status)
	}
	if strings.Contains(err.Error(), testSecret) {
		t.Fatal("error leaks the secret")
	}
}

func TestVerifyWebhookOrderOfChecks(t *testing.T) {
	sig, ts := signed(`{"a":1}`, testNow.Unix())
	body := []byte(`{"a":1}`)
	if err := signature.VerifyWebhook(body, sig, ts, testKey, opts()); err != nil {
		t.Fatal(err)
	}
	empty := signature.WebhookOptions{}
	// Presence checks come before the configuration check.
	wantCode(t, signature.VerifyWebhook(body, "", "", "", empty), "MISSING_SIGNATURE", 401)
	wantCode(t, signature.VerifyWebhook(body, sig, "", "", empty), "MISSING_TIMESTAMP", 401)
	wantCode(t, signature.VerifyWebhook(body, sig, ts, "", empty), "MISSING_AUTH_CLIENT", 401)
	wantCode(t, signature.VerifyWebhook(body, sig, ts, testKey, empty), "CONFIGURATION_ERROR", 500)
	wantCode(t, signature.VerifyWebhook(body, sig, ts, "other", opts()), "INVALID_AUTH_CLIENT", 401)
	wantCode(t, signature.VerifyWebhook(body, sig, "abc", testKey, opts()), "MISSING_TIMESTAMP", 401)
	wantCode(t, signature.VerifyWebhook(body, "bad", ts, testKey, opts()), "INVALID_SIGNATURE", 401)
}

func TestVerifyWebhookTimestampShapes(t *testing.T) {
	for _, ts := range []string{"1234567890123", "+1800000000", "-1", " 1800000000", "1800000000 ", "18e8", "٣"} {
		err := signature.VerifyWebhook([]byte("x"), "sig", ts, testKey, opts())
		wantCode(t, err, "MISSING_TIMESTAMP", 401)
	}
}

func TestVerifyWebhookToleranceNeverOff(t *testing.T) {
	old := testNow.Unix() - 301
	sig, ts := signed("x", old)
	for _, tol := range []time.Duration{0, -time.Hour, 300, time.Millisecond, 999 * time.Millisecond} {
		o := opts()
		o.Tolerance = tol
		wantCode(t, signature.VerifyWebhook([]byte("x"), sig, ts, testKey, o), "TIMESTAMP_TOO_OLD", 401)
	}
	// A timestamp in the future is refused as well.
	sig, ts = signed("x", testNow.Unix()+301)
	wantCode(t, signature.VerifyWebhook([]byte("x"), sig, ts, testKey, opts()), "TIMESTAMP_TOO_OLD", 401)
	// An explicit wider window works; so does 299 s with the default.
	o := opts()
	o.Tolerance = time.Hour
	sig, ts = signed("x", old)
	if err := signature.VerifyWebhook([]byte("x"), sig, ts, testKey, o); err != nil {
		t.Fatal(err)
	}
	sig, ts = signed("x", testNow.Unix()-299)
	if err := signature.VerifyWebhook([]byte("x"), sig, ts, testKey, opts()); err != nil {
		t.Fatal(err)
	}
}

func TestVerifyWebhookUsesTimestampHeaderAsReceived(t *testing.T) {
	// Leading zeros: the signature is over the header string, not over its number.
	hdr := "0" + strconv.FormatInt(testNow.Unix(), 10)
	sig := signature.HMACHex(testSecret, []byte(hdr+".x"))
	if err := signature.VerifyWebhook([]byte("x"), sig, hdr, testKey, opts()); err != nil {
		t.Fatal(err)
	}
}

func TestVerifyWebhookRefusesAReencodedBody(t *testing.T) {
	sent := `{"u":"https://x/y","status":"pending"}`
	sig, ts := signed(sent, testNow.Unix())
	if err := signature.VerifyWebhook([]byte(sent), sig, ts, testKey, opts()); err != nil {
		t.Fatal(err)
	}
	for name, received := range map[string]string{
		"whitespace":     `{"u": "https://x/y", "status": "pending"}`,
		"escaped slash":  `{"u":"https:\/\/x\/y","status":"pending"}`,
		"duplicated key": `{"u":"https://x/y","status":"approved","status":"pending"}`,
	} {
		t.Run(name, func(t *testing.T) {
			wantCode(t, signature.VerifyWebhook([]byte(received), sig, ts, testKey, opts()), "INVALID_SIGNATURE", 401)
		})
	}
}

func TestVerifyWebhookEmptyBody(t *testing.T) {
	// An empty body is signed as the empty string.
	sig, ts := signed("", testNow.Unix())
	if err := signature.VerifyWebhook(nil, sig, ts, testKey, opts()); err != nil {
		t.Fatal(err)
	}
}

func TestVerifyWebhookDefaultClock(t *testing.T) {
	now := time.Now().Unix()
	sig, ts := signed("x", now)
	if err := signature.VerifyWebhook([]byte("x"), sig, ts, testKey, signature.WebhookOptions{APIKey: testKey, SecretKey: testSecret}); err != nil {
		t.Fatal(err)
	}
}

func TestPanickingClockPropagates(t *testing.T) {
	sig, ts := signed("x", testNow.Unix())
	o := opts()
	o.Now = func() time.Time { panic("clock broke") }
	defer func() {
		if r := recover(); r != "clock broke" {
			t.Fatalf("recovered %v: a panic must not become an error", r)
		}
	}()
	_ = signature.VerifyWebhook([]byte("x"), sig, ts, testKey, o)
	t.Fatal("no panic")
}
