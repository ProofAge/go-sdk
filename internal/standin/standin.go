// Package standin is an independent stand-in for the ProofAge API, for the SDK's
// end-to-end tests. It checks every request the way the real API does
// (app/Support/Api/CanonicalRequest.php and VerifyHmacSignature), with its own code, and it
// deliberately does not import the SDK's signature package: it rebuilds the canonical
// string from the request line exactly as received (r.RequestURI, never r.URL, which
// re-encodes), so any re-encoding by net/http, or a wrong multipart or query encoding in
// the SDK, is refused with 401 just as production would refuse it.
package standin

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"mime"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Credentials the stand-in accepts.
const (
	APIKey    = "pk_test_standin"
	SecretKey = "sk_test_standin"
)

// VerificationID is the one verification the stand-in knows.
const VerificationID = "0192a3b4-c5d6-7e8f-9a0b-1c2d3e4f5a6b"

const toleranceSeconds = 300

// Injection is a canned answer for the next matching request. It is sent after the
// request has passed the signature check, unless BeforeAuth is set.
type Injection struct {
	// Match is "METHOD /path-prefix" (for example "POST /v1/verifications"); empty matches any request.
	Match      string
	Status     int
	Body       string
	Headers    map[string]string
	BeforeAuth bool
}

// Entry is what the stand-in saw of one request.
type Entry struct {
	Method, RequestURI string
	// Verdict is "accepted" or the reason the request was refused.
	Verdict string
	Status  int
	// Header values worth asserting on.
	SDK, UserAgent, IdempotencyKey, Timestamp, Signature, Accept string
	Body                                                         []byte
}

// Server is the stand-in API.
type Server struct {
	*httptest.Server
	// Prefix, when set, is stripped from the request line first, as a proxy would; a
	// request without it is a 404.
	Prefix string
	// Now returns the server's clock for the timestamp window; default time.Now.
	Now func() time.Time

	mu       sync.Mutex
	log      []Entry
	inject   []Injection
	uploads  map[string]upload
	seenSigs map[string]bool
}

type upload struct {
	data        []byte
	contentType string
}

// New starts a stand-in. Close it with Close.
func New() *Server { return NewWithPrefix("") }

// NewWithPrefix starts a stand-in mounted under a path prefix such as "/proofage-proxy".
func NewWithPrefix(prefix string) *Server {
	s := &Server{Prefix: prefix, Now: time.Now, uploads: map[string]upload{}, seenSigs: map[string]bool{}}
	s.Server = httptest.NewServer(http.HandlerFunc(s.handle))
	return s
}

// Inject queues a canned answer; answers are used in order, one per matching request.
func (s *Server) Inject(i ...Injection) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.inject = append(s.inject, i...)
}

// Log returns every request seen so far.
func (s *Server) Log() []Entry {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]Entry(nil), s.log...)
}

// Accepted returns the requests that passed the signature check.
func (s *Server) Accepted() []Entry {
	var out []Entry
	for _, e := range s.Log() {
		if e.Verdict == "accepted" {
			out = append(out, e)
		}
	}
	return out
}

func rawURLEncode(v string) string {
	const hexDigits = "0123456789ABCDEF"
	var b strings.Builder
	for i := 0; i < len(v); i++ {
		c := v[i]
		if c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == '_' || c == '.' || c == '~' {
			b.WriteByte(c)
		} else {
			b.WriteByte('%')
			b.WriteByte(hexDigits[c>>4])
			b.WriteByte(hexDigits[c&15])
		}
	}
	return b.String()
}

// normalizeQuery is Symfony's Request::normalizeQueryString: pairs decoded the PHP way,
// sorted by key, encoded again with rawurlencode.
func normalizeQuery(raw string) string {
	type pair struct{ k, v string }
	var pairs []pair
	for _, part := range strings.Split(raw, "&") {
		if part == "" {
			continue
		}
		k, v, _ := strings.Cut(part, "=")
		dk, err1 := url.QueryUnescape(k)
		dv, err2 := url.QueryUnescape(v)
		if err1 != nil || err2 != nil {
			dk, dv = k, v
		}
		pairs = append(pairs, pair{dk, dv})
	}
	sort.SliceStable(pairs, func(i, j int) bool { return pairs[i].k < pairs[j].k })
	out := make([]string, len(pairs))
	for i, p := range pairs {
		out[i] = rawURLEncode(p.k) + "=" + rawURLEncode(p.v)
	}
	return strings.Join(out, "&")
}

func hmacHex(secret, message string) string {
	m := hmac.New(sha256.New, []byte(secret))
	m.Write([]byte(message))
	return hex.EncodeToString(m.Sum(nil))
}

type parsedMultipart struct {
	fields   [][2]string
	hashes   []string
	filename string
	ctype    string
	data     []byte
}

func parseMultipartBody(contentType string, body []byte) (*parsedMultipart, error) {
	_, params, err := mime.ParseMediaType(contentType)
	if err != nil {
		return nil, err
	}
	mr := multipart.NewReader(bytes.NewReader(body), params["boundary"])
	out := &parsedMultipart{}
	for {
		p, err := mr.NextPart()
		if err == io.EOF {
			return out, nil
		}
		if err != nil {
			return nil, err
		}
		data, err := io.ReadAll(p)
		if err != nil {
			return nil, err
		}
		if p.FileName() != "" {
			sum := sha256.Sum256(data)
			out.hashes = append(out.hashes, hex.EncodeToString(sum[:]))
			out.filename, out.ctype, out.data = p.FileName(), p.Header.Get("Content-Type"), data
		} else {
			out.fields = append(out.fields, [2]string{p.FormName(), string(data)})
		}
	}
}

var (
	timestampPattern = regexp.MustCompile(`^[0-9]{1,12}$`)
	idempotencyKeyRE = regexp.MustCompile(`^[\x21-\x7e]{1,255}$`)
)

func (s *Server) handle(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	entry := Entry{
		Method: r.Method, RequestURI: r.RequestURI, SDK: r.Header.Get("X-ProofAge-Sdk"), UserAgent: r.Header.Get("User-Agent"),
		IdempotencyKey: r.Header.Get("Idempotency-Key"), Timestamp: r.Header.Get("X-Timestamp"),
		Signature: r.Header.Get("X-HMAC-Signature"), Accept: r.Header.Get("Accept"), Body: body,
	}
	finish := func(status int, verdict string) {
		entry.Status, entry.Verdict = status, verdict
		s.mu.Lock()
		s.log = append(s.log, entry)
		s.mu.Unlock()
	}

	// The request line exactly as received.
	target := r.RequestURI
	if s.Prefix != "" {
		if !strings.HasPrefix(target, s.Prefix+"/") {
			writeJSON(w, 404, `{"message":"no such prefix"}`, nil)
			finish(404, "outside the prefix")
			return
		}
		target = strings.TrimPrefix(target, s.Prefix)
	}
	rawPath, rawQuery, _ := strings.Cut(target, "?")

	if inj, ok := s.takeInjection(r.Method, rawPath, true); ok {
		writeJSON(w, inj.Status, inj.Body, inj.Headers)
		finish(inj.Status, "injected before auth")
		return
	}

	if reason := s.refusal(r, rawPath, rawQuery, body); reason != "" {
		status, code := 401, "INVALID_SIGNATURE"
		var headers map[string]string
		switch {
		case strings.HasPrefix(reason, "X-API-Key"):
			code = "INVALID_API_KEY"
		case strings.HasPrefix(reason, "X-Timestamp is outside"):
			code = "TIMESTAMP_OUT_OF_RANGE"
		case strings.HasPrefix(reason, "replayed"):
			code = "REPLAYED_REQUEST"
		case strings.HasPrefix(reason, "Idempotency-Key"):
			status, code = 400, "IDEMPOTENCY_KEY_REQUIRED"
		}
		writeJSON(w, status, `{"error":{"code":"`+code+`","message":"`+reason+`"}}`, headers)
		finish(status, reason)
		return
	}

	if inj, ok := s.takeInjection(r.Method, rawPath, false); ok {
		writeJSON(w, inj.Status, inj.Body, inj.Headers)
		finish(inj.Status, "accepted")
		return
	}
	status := s.route(w, r, rawPath, rawQuery, body)
	finish(status, "accepted")
}

func (s *Server) takeInjection(method, path string, before bool) (Injection, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i, inj := range s.inject {
		if inj.BeforeAuth != before {
			continue
		}
		if inj.Match != "" {
			m, p, _ := strings.Cut(inj.Match, " ")
			if m != method || !strings.HasPrefix(path, p) {
				continue
			}
		}
		s.inject = append(s.inject[:i:i], s.inject[i+1:]...)
		return inj, true
	}
	return Injection{}, false
}

// refusal returns why production would refuse the request, or "".
func (s *Server) refusal(r *http.Request, rawPath, rawQuery string, body []byte) string {
	if r.Header.Get("X-API-Key") != APIKey {
		return "X-API-Key is not the public key"
	}
	ts := r.Header.Get("X-Timestamp")
	if !timestampPattern.MatchString(ts) {
		return "X-Timestamp is missing or malformed"
	}
	n, _ := strconv.ParseInt(ts, 10, 64)
	if d := s.Now().Unix() - n; d > toleranceSeconds || d < -toleranceSeconds {
		return "X-Timestamp is outside the window"
	}

	canonical := ts + "." + strings.ToUpper(r.Method) + rawPath
	if q := normalizeQuery(rawQuery); q != "" {
		canonical += "?" + q
	}
	if strings.HasPrefix(r.Header.Get("Content-Type"), "multipart/form-data") {
		mp, err := parseMultipartBody(r.Header.Get("Content-Type"), body)
		if err != nil {
			return "multipart body does not parse"
		}
		sort.SliceStable(mp.fields, func(i, j int) bool { return mp.fields[i][0] < mp.fields[j][0] })
		parts := make([]string, len(mp.fields))
		for i, f := range mp.fields {
			parts[i] = rawURLEncode(f[0]) + "=" + rawURLEncode(f[1])
		}
		sort.Strings(mp.hashes)
		canonical += "\n" + strings.Join(parts, "&") + "\n" + strings.Join(mp.hashes, ",")
	} else {
		canonical += string(body)
	}
	expected := hmacHex(SecretKey, canonical)
	if !hmac.Equal([]byte(r.Header.Get("X-HMAC-Signature")), []byte(expected)) {
		return "X-HMAC-Signature does not match"
	}

	if r.Method == "POST" && (rawPath == "/v1/verifications" || rawPath == "/v1/webhook-subscriptions") &&
		!idempotencyKeyRE.MatchString(r.Header.Get("Idempotency-Key")) {
		return "Idempotency-Key missing on a create"
	}

	if r.Method != "GET" && r.Method != "HEAD" {
		s.mu.Lock()
		defer s.mu.Unlock()
		if s.seenSigs[expected] {
			return "replayed request"
		}
		s.seenSigs[expected] = true
	}
	return ""
}

func writeJSON(w http.ResponseWriter, status int, body string, headers map[string]string) {
	h := w.Header()
	h.Set("Date", time.Now().UTC().Format(http.TimeFormat))
	if body != "" {
		h.Set("Content-Type", "application/json")
	}
	for k, v := range headers {
		h.Set(k, v)
	}
	w.WriteHeader(status)
	if body != "" && status != http.StatusNoContent {
		_, _ = io.WriteString(w, body)
	}
}

func verification(status string, extra map[string]any) map[string]any {
	v := map[string]any{
		"id": VerificationID, "external_id": "order-42", "external_metadata": map[string]any{"plan": "pro"},
		"redirect_url": nil, "status": status, "reason": nil,
		"duplicate_check": map[string]any{"checked": true, "duplicate_count": 0, "duplicates": []any{}},
		"erasure":         nil,
		"privacy_mode":    "protected", "private_discard_media": nil, "private_skip_device_signals": nil, "private_data_deleted_at": nil,
		"consent_accepted_at": "2026-12-06T10:00:00+00:00",
		"created_at":          "2026-12-06T09:59:00+00:00", "updated_at": "2026-12-06T10:00:00+00:00",
	}
	for k, e := range extra {
		v[k] = e
	}
	return v
}

func reply(w http.ResponseWriter, status int, v any) int {
	b, _ := json.Marshal(v)
	writeJSON(w, status, string(b), nil)
	return status
}

// route answers the 17 operations with fixtures.
func (s *Server) route(w http.ResponseWriter, r *http.Request, path, query string, body []byte) int {
	id := "/v1/verifications/" + VerificationID
	var in map[string]any
	if len(body) > 0 && !strings.HasPrefix(r.Header.Get("Content-Type"), "multipart/") {
		_ = json.Unmarshal(body, &in)
	}
	switch {
	case r.Method == "GET" && path == "/v1/workspace":
		return reply(w, 200, map[string]any{"id": "ws_1", "name": "Stand-in", "flow_type": "age", "mode": "test", "age_mode": "threshold",
			"age_threshold": 18, "verification_type": "age", "redirect_url": nil, "webhook_url": "https://example.com/hook",
			"webhook_include_document_data": false, "allow_expired_documents": false, "allow_duplicate_accounts": true,
			"privacy_mode": "protected", "private_discard_media": nil, "private_skip_device_signals": nil})
	case r.Method == "GET" && path == "/v1/consent":
		return reply(w, 200, map[string]any{"id": 3, "version": 3, "text_sha256": strings.Repeat("ab", 32), "url": "https://proofage.net/consent/3"})
	case r.Method == "POST" && path == "/v1/verifications":
		return reply(w, 201, verification("created", map[string]any{"external_id": in["external_id"], "external_metadata": in["external_metadata"], "url": "https://idv.proofage.net/q/AB12cd34Ef", "consent_accepted_at": nil}))
	case r.Method == "GET" && path == "/v1/verifications":
		return reply(w, 200, map[string]any{"data": []any{verification("approved", map[string]any{"external_metadata": []any{}})}, "next_cursor": "cursor-2"})
	case r.Method == "GET" && path == id:
		return reply(w, 200, verification("approved", nil))
	case r.Method == "POST" && path == id+"/consent":
		return reply(w, 200, map[string]any{"consent_version_id": in["consent_version_id"], "consent_accepted_at": "2026-12-06T10:00:00+00:00"})
	case r.Method == "POST" && path == id+"/media":
		mp, err := parseMultipartBody(r.Header.Get("Content-Type"), body)
		if err != nil {
			return reply(w, 422, map[string]any{"message": "bad multipart"})
		}
		s.mu.Lock()
		s.uploads[VerificationID] = upload{data: mp.data, contentType: mp.ctype}
		s.mu.Unlock()
		writeJSON(w, 200, "", nil)
		return 200
	case r.Method == "POST" && path == id+"/submit":
		writeJSON(w, 200, "", nil)
		return 200
	case r.Method == "GET" && path == id+"/document":
		return reply(w, 200, map[string]any{
			"document": map[string]any{"type": "passport", "issuing_country": "DE", "issuing_subdivision": nil,
				"fields": map[string]any{"first_name": "Erika", "last_name": "Mustermann", "date_of_birth": "1990-01-02", "document_number": "C01X00T47"}},
			"media": []any{map[string]any{"id": "media-1", "type": "document", "url": "https://api.proofage.net/v1/verifications/" + VerificationID + "/media/media-1"}},
			"meta":  map[string]any{"attempt_id": "att_1"},
		})
	case r.Method == "GET" && path == id+"/media/media-1":
		s.mu.Lock()
		up := s.uploads[VerificationID]
		s.mu.Unlock()
		w.Header().Set("Content-Type", firstNonEmpty(up.contentType, "image/jpeg"))
		w.Header().Set("Date", time.Now().UTC().Format(http.TimeFormat))
		w.WriteHeader(200)
		_, _ = w.Write(up.data)
		return 200
	case r.Method == "GET" && path == id+"/estimation":
		return reply(w, 200, map[string]any{"verification_id": VerificationID, "attempt_id": "att_1",
			"age_threshold": map[string]any{"minimum": 18, "passed": true, "confidence": 0.97}, "gender": map[string]any{"value": 0, "confidence": 0.88}})
	case r.Method == "POST" && path == id+"/blocked-face":
		writeJSON(w, 204, "", nil)
		return 204
	case r.Method == "DELETE" && path == id+"/personal-data":
		return reply(w, 200, verification("approved", map[string]any{"erasure": map[string]any{
			"erased_at": "2026-12-06T10:05:00+00:00", "scope": "personal_data", "reason": in["reason_code"], "requested_via": "customer"}}))
	case r.Method == "POST" && path == id+"/test-outcome":
		return reply(w, 200, verification(toString(in["status"]), nil))
	case r.Method == "POST" && path == "/v1/webhook-subscriptions":
		return reply(w, 201, map[string]any{"id": "whs_1", "url": in["url"], "statuses": in["statuses"],
			"include_document_data": in["include_document_data"] == true, "created_at": "2026-12-06T10:00:00+00:00"})
	case r.Method == "GET" && path == "/v1/webhook-subscriptions":
		return reply(w, 200, map[string]any{"data": []any{map[string]any{"id": "whs_1", "url": "https://example.com/h", "statuses": nil,
			"include_document_data": false, "created_at": "2026-12-06T10:00:00+00:00"}}})
	case r.Method == "DELETE" && path == "/v1/webhook-subscriptions/whs_1":
		writeJSON(w, 204, "", nil)
		return 204
	}
	return reply(w, 404, map[string]any{"error": map[string]any{"code": "NOT_FOUND", "message": r.Method + " " + path}})
}

func toString(v any) string {
	s, _ := v.(string)
	return s
}

func firstNonEmpty(values ...string) string {
	for _, v := range values {
		if v != "" {
			return v
		}
	}
	return ""
}
