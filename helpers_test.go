package proofage

import (
	"context"
	"github.com/ProofAge/go-sdk/signature"
	"io"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"
)

const (
	testAPIKey    = "pk_test_0123456789abcdef"
	testSecretKey = "sk_test_TOPSECRET_9876543210"
)

// fakeTime is a clock that only moves when the SDK sleeps, and records the sleeps.
type fakeTime struct {
	mu     sync.Mutex
	now    time.Time
	sleeps []time.Duration
}

func newFakeTime() *fakeTime {
	return &fakeTime{now: time.Date(2026, 12, 6, 10, 0, 0, 0, time.UTC)}
}

func (f *fakeTime) Now() time.Time {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.now
}

func (f *fakeTime) Sleep(ctx context.Context, d time.Duration) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.sleeps = append(f.sleeps, d)
	f.now = f.now.Add(d)
	return nil
}

func (f *fakeTime) Sleeps() []time.Duration {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]time.Duration(nil), f.sleeps...)
}

// seenRequest is what a fake transport saw.
type seenRequest struct {
	Method, RequestURI string
	Header             http.Header
	Body               []byte
}

// step is one scripted answer: a response, or an error, or a function.
type step struct {
	resp *http.Response
	err  error
	fn   func(*http.Request) (*http.Response, error)
}

// scriptTransport answers from a script; the last step repeats.
type scriptTransport struct {
	mu    sync.Mutex
	steps []step
	seen  []seenRequest
}

func (s *scriptTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	var body []byte
	if r.Body != nil {
		body, _ = io.ReadAll(r.Body)
		r.Body.Close()
	}
	s.mu.Lock()
	s.seen = append(s.seen, seenRequest{Method: r.Method, RequestURI: r.URL.RequestURI(), Header: r.Header.Clone(), Body: body})
	i := len(s.seen) - 1
	if i >= len(s.steps) {
		i = len(s.steps) - 1
	}
	st := s.steps[i]
	s.mu.Unlock()
	if st.fn != nil {
		return st.fn(r)
	}
	if st.err != nil {
		return nil, st.err
	}
	// Give each call its own body reader.
	resp := *st.resp
	resp.Request = r
	return &resp, nil
}

func (s *scriptTransport) Seen() []seenRequest {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]seenRequest(nil), s.seen...)
}

func respond(status int, body string, headers ...string) step {
	h := http.Header{}
	for i := 0; i+1 < len(headers); i += 2 {
		h.Set(headers[i], headers[i+1])
	}
	if body != "" && h.Get("Content-Type") == "" {
		h.Set("Content-Type", "application/json")
	}
	return step{resp: &http.Response{
		StatusCode: status,
		Status:     http.StatusText(status),
		Header:     h,
		Body:       io.NopCloser(strings.NewReader(body)),
	}}
}

// respondFresh builds a new body reader on every call, for repeated steps.
func respondFresh(status int, body string, headers ...string) step {
	return step{fn: func(r *http.Request) (*http.Response, error) {
		st := respond(status, body, headers...)
		st.resp.Request = r
		return st.resp, nil
	}}
}

func failWith(err error) step { return step{err: err} }

// testClient builds a client over a scripted transport with fake time.
func testClient(t *testing.T, steps ...step) (*Client, *scriptTransport, *fakeTime) {
	t.Helper()
	// Responses with a body must be rebuilt per call: wrap plain steps.
	wrapped := make([]step, len(steps))
	for i, st := range steps {
		if st.resp != nil {
			resp := st.resp
			bodyBytes, _ := io.ReadAll(resp.Body)
			wrapped[i] = step{fn: func(r *http.Request) (*http.Response, error) {
				c := *resp
				c.Header = resp.Header.Clone()
				c.Body = io.NopCloser(strings.NewReader(string(bodyBytes)))
				c.Request = r
				return &c, nil
			}}
		} else {
			wrapped[i] = st
		}
	}
	tr := &scriptTransport{steps: wrapped}
	ft := newFakeTime()
	c, err := NewClient(Config{
		APIKey:     testAPIKey,
		SecretKey:  testSecretKey,
		HTTPClient: &http.Client{Transport: tr},
		Clock:      ft.Now,
	})
	if err != nil {
		t.Fatal(err)
	}
	c.core.sleep = ft.Sleep
	return c, tr, ft
}

const verificationJSON = `{"id":"0192a3b4-c5d6-7e8f-9a0b-1c2d3e4f5a6b","external_id":"order-42","external_metadata":null,"redirect_url":null,"status":"created","reason":null,"duplicate_check":{"checked":false,"duplicate_count":0,"duplicates":[]},"erasure":null,"consent_accepted_at":null,"created_at":"2026-12-06T10:00:00+00:00","updated_at":"2026-12-06T10:00:00+00:00"}`

const createdJSON = `{"id":"0192a3b4-c5d6-7e8f-9a0b-1c2d3e4f5a6b","external_id":"order-42","external_metadata":null,"redirect_url":null,"status":"created","reason":null,"duplicate_check":{"checked":false,"duplicate_count":0,"duplicates":[]},"erasure":null,"consent_accepted_at":null,"created_at":"2026-12-06T10:00:00+00:00","updated_at":"2026-12-06T10:00:00+00:00","url":"https://idv.proofage.net/v/abc"}`

func signForTest(canonical string) string {
	return signature.HMACHex(testSecretKey, []byte(canonical))
}
