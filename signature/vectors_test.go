package signature_test

import (
	"encoding/base64"
	"encoding/json"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/ProofAge/go-sdk/signature"
)

const vectorsVersion = 1

type fileVector struct {
	Field         string `json:"field"`
	Filename      string `json:"filename"`
	ContentBase64 string `json:"content_base64"`
	SHA256        string `json:"sha256"`
}

type vector struct {
	Name              string          `json:"name"`
	Form              string          `json:"form"`
	Method            string          `json:"method"`
	Path              string          `json:"path"`
	Query             *string         `json:"query"`
	Body              string          `json:"body"`
	Fields            map[string]any  `json:"fields"`
	Files             []fileVector    `json:"files"`
	Timestamp         json.RawMessage `json:"timestamp"`
	Payload           string          `json:"payload"`
	Canonical         string          `json:"canonical"`
	Expected          string          `json:"expected"`
	ExpectedCanonical string          `json:"expected_canonical"`
}

type vectorFile struct {
	Version     int      `json:"version"`
	Secret      string   `json:"secret"`
	JSON        []vector `json:"json"`
	Multipart   []vector `json:"multipart"`
	Timestamped []vector `json:"timestamped"`
	Webhook     []vector `json:"webhook"`
}

func loadVectors(t *testing.T) vectorFile {
	t.Helper()
	raw, err := os.ReadFile("../testdata/sdk-standard/fixtures/hmac-vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var v vectorFile
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	if v.Version != vectorsVersion {
		t.Fatalf("hmac-vectors.json version is %d, tests expect %d: review the vector changes and update vectorsVersion", v.Version, vectorsVersion)
	}
	return v
}

// normalizedQuery runs a vector's raw query through url.ParseQuery (as a server would
// see it) and the package's own normaliser.
func normalizedQuery(t *testing.T, q *string) string {
	t.Helper()
	if q == nil {
		return ""
	}
	parsed, err := url.ParseQuery(*q)
	if err != nil {
		t.Fatal(err)
	}
	m := map[string]string{}
	for k, vs := range parsed {
		m[k] = vs[0]
	}
	return signature.QueryString(m)
}

func decodeFields(t *testing.T, raw map[string]any) map[string]any {
	t.Helper()
	// Re-decode so numbers arrive as json.Number, the way an application might hold them.
	b, err := json.Marshal(raw)
	if err != nil {
		t.Fatal(err)
	}
	dec := json.NewDecoder(strings.NewReader(string(b)))
	dec.UseNumber()
	var out map[string]any
	if err := dec.Decode(&out); err != nil {
		t.Fatal(err)
	}
	return out
}

func fileHashes(t *testing.T, files []fileVector) []string {
	t.Helper()
	var hashes []string
	for _, f := range files {
		content, err := base64.StdEncoding.DecodeString(f.ContentBase64)
		if err != nil {
			t.Fatal(err)
		}
		h := signature.SHA256Hex(content)
		if h != f.SHA256 {
			t.Fatalf("SHA256Hex(%s) = %s, vector says %s", f.Filename, h, f.SHA256)
		}
		hashes = append(hashes, h)
	}
	return hashes
}

func timestampString(t *testing.T, raw json.RawMessage) string {
	t.Helper()
	if len(raw) == 0 {
		return ""
	}
	var s string
	if err := json.Unmarshal(raw, &s); err == nil {
		return s
	}
	return string(raw)
}

func TestJSONVectors(t *testing.T) {
	v := loadVectors(t)
	for _, c := range v.JSON {
		t.Run(c.Name, func(t *testing.T) {
			got := signature.CanonicalJSON(c.Method, c.Path, normalizedQuery(t, c.Query), []byte(c.Body), "")
			if got != c.Canonical {
				t.Fatalf("canonical:\n got %q\nwant %q", got, c.Canonical)
			}
			if sig := signature.HMACHex(v.Secret, []byte(got)); sig != c.Expected {
				t.Fatalf("signature %s, want %s", sig, c.Expected)
			}
		})
	}
}

func TestMultipartVectors(t *testing.T) {
	v := loadVectors(t)
	for _, c := range v.Multipart {
		t.Run(c.Name, func(t *testing.T) {
			got := signature.CanonicalMultipart(c.Method, c.Path, "", decodeFields(t, c.Fields), fileHashes(t, c.Files), "")
			if got != c.Canonical {
				t.Fatalf("canonical:\n got %q\nwant %q", got, c.Canonical)
			}
			if sig := signature.HMACHex(v.Secret, []byte(got)); sig != c.Expected {
				t.Fatalf("signature %s, want %s", sig, c.Expected)
			}
		})
	}
}

func TestMultipartVectorsWithFloatNumbers(t *testing.T) {
	// The same vectors with numbers decoded by plain json.Unmarshal (float64).
	v := loadVectors(t)
	for _, c := range v.Multipart {
		got := signature.CanonicalMultipart(c.Method, c.Path, "", c.Fields, fileHashes(t, c.Files), "")
		if got != c.Canonical {
			t.Errorf("%s: canonical:\n got %q\nwant %q", c.Name, got, c.Canonical)
		}
	}
}

func TestTimestampedVectors(t *testing.T) {
	v := loadVectors(t)
	if len(v.Timestamped) == 0 {
		t.Fatal("no timestamped vectors")
	}
	for _, c := range v.Timestamped {
		t.Run(c.Form+": "+c.Name, func(t *testing.T) {
			ts := timestampString(t, c.Timestamp)
			var got string
			switch c.Form {
			case "json":
				got = signature.CanonicalJSON(c.Method, c.Path, normalizedQuery(t, c.Query), []byte(c.Body), ts)
			case "multipart":
				got = signature.CanonicalMultipart(c.Method, c.Path, "", decodeFields(t, c.Fields), fileHashes(t, c.Files), ts)
			default:
				t.Fatalf("unknown form %q", c.Form)
			}
			if got != c.Canonical {
				t.Fatalf("canonical:\n got %q\nwant %q", got, c.Canonical)
			}
			if sig := signature.HMACHex(v.Secret, []byte(got)); sig != c.Expected {
				t.Fatalf("signature %s, want %s", sig, c.Expected)
			}
		})
	}
}

func TestWebhookVectors(t *testing.T) {
	v := loadVectors(t)
	for _, c := range v.Webhook {
		t.Run(c.Name, func(t *testing.T) {
			ts := timestampString(t, c.Timestamp)
			var unix int64
			for _, ch := range ts {
				unix = unix*10 + int64(ch-'0')
			}
			opts := signature.WebhookOptions{
				APIKey:    "pk",
				SecretKey: v.Secret,
				Now:       func() time.Time { return time.Unix(unix, 0) },
			}
			if got := signature.SignWebhook([]byte(c.Payload), v.Secret, unix); got != c.Expected {
				t.Fatalf("SignWebhook = %s, want %s", got, c.Expected)
			}
			if err := signature.VerifyWebhook([]byte(c.Payload), c.Expected, ts, "pk", opts); err != nil {
				t.Fatalf("raw-body signature refused: %v", err)
			}
			if c.ExpectedCanonical != "" {
				if err := signature.VerifyWebhook([]byte(c.Payload), c.ExpectedCanonical, ts, "pk", opts); err != nil {
					t.Fatalf("canonical re-encoding signature refused: %v", err)
				}
				if got, ok := signature.CanonicalizeJSON([]byte(c.Payload)); !ok || got == c.Payload {
					t.Fatalf("canonical form = %q, %v; want a form that differs from the raw body", got, ok)
				}
			}
		})
	}
}
