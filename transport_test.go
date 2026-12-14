package proofage

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

const (
	vid          = "0192a3b4-c5d6-7e8f-9a0b-1c2d3e4f5a6b"
	rateLimit    = `{"error":{"code":"RATE_LIMIT","message":"Too many requests"}}`
	replayed     = `{"error":{"code":"REPLAYED_REQUEST","message":"replayed"}}`
	outOfRange   = `{"error":{"code":"TIMESTAMP_OUT_OF_RANGE","message":"clock"}}`
	inProgress   = `{"error":{"code":"IDEMPOTENCY_KEY_IN_PROGRESS","message":"running"}}`
	reauthLimit  = `{"error":{"code":"REAUTH_RATE_LIMITED","message":"daily"}}`
	serverErrMsg = `{"error":{"code":"SERVER_ERROR","message":"boom"}}`
)

func dialRefused() error {
	return &url.Error{Op: "Post", URL: "https://x", Err: &net.OpError{Op: "dial", Net: "tcp", Err: errors.New("connection refused")}}
}

func dialTimeoutErr() error {
	return &url.Error{Op: "Post", URL: "https://x", Err: &net.OpError{Op: "dial", Net: "tcp", Err: timeoutErr{}}}
}

type timeoutErr struct{}

func (timeoutErr) Error() string   { return "i/o timeout" }
func (timeoutErr) Timeout() bool   { return true }
func (timeoutErr) Temporary() bool { return true }

func dnsFailure() error {
	return &url.Error{Op: "Post", URL: "https://x", Err: &net.OpError{Op: "dial", Err: &net.DNSError{Err: "no such host", Name: "x", IsNotFound: true}}}
}

func dnsOnly() error {
	return &url.Error{Op: "Post", URL: "https://x", Err: &net.DNSError{Err: "no such host", Name: "x"}}
}

func dropped() error {
	return &url.Error{Op: "Post", URL: "https://x", Err: io.ErrUnexpectedEOF}
}

func attemptTimeout() step {
	return step{fn: func(r *http.Request) (*http.Response, error) {
		<-r.Context().Done()
		return nil, &url.Error{Op: r.Method, URL: r.URL.String(), Err: r.Context().Err()}
	}}
}

// callKind runs one kind of call against the client.
type callKind struct {
	name string
	// keyed calls carry an Idempotency-Key.
	run   func(c *Client) error
	safe  bool // retried on 5xx, timeouts, dropped connections
	keyed bool
}

func callKinds() []callKind {
	ctx := context.Background()
	return []callKind{
		{"GET", func(c *Client) error { _, err := c.Verifications.Get(ctx, vid); return err }, true, false},
		{"keyed POST", func(c *Client) error {
			_, err := c.Verifications.Create(ctx, CreateVerificationParams{ExternalID: "x"})
			return err
		}, true, true},
		{"plain POST", func(c *Client) error { return c.Verifications.Submit(ctx, vid) }, false, false},
		{"DELETE", func(c *Client) error { return c.WebhookSubscriptions.Delete(ctx, "sub_1") }, false, false},
	}
}

func TestRetryTableStatuses(t *testing.T) {
	type row struct {
		status    int
		body      string
		safeTries int // attempts for GET and keyed POST
		plainTry  int // attempts for plain POST and DELETE
	}
	rows := []row{
		{500, serverErrMsg, 3, 1},
		{502, "", 3, 1},
		{503, "", 3, 1},
		{408, "", 3, 1},
		{429, rateLimit, 3, 3},
		{404, `{"message":"nope"}`, 1, 1},
		{422, `{"message":"bad","errors":{"a":["b"]}}`, 1, 1},
		{401, `{"error":{"code":"INVALID_SIGNATURE","message":"no"}}`, 1, 1},
		{409, `{"error":{"code":"VERIFICATION_PROCESSING","message":"wait"}}`, 1, 1},
	}
	for _, kind := range callKinds() {
		for _, r := range rows {
			t.Run(kind.name+" "+http.StatusText(r.status), func(t *testing.T) {
				c, tr, _ := testClient(t, respond(r.status, r.body))
				err := kind.run(c)
				if err == nil {
					t.Fatal("expected an error")
				}
				want := r.plainTry
				if kind.safe {
					want = r.safeTries
				}
				if got := len(tr.Seen()); got != want {
					t.Fatalf("%d attempts, want %d (err %v)", got, want, err)
				}
				var apiErr *APIError
				if !errors.As(err, &apiErr) || apiErr.StatusCode != r.status {
					t.Fatalf("error %v is not an APIError with status %d", err, r.status)
				}
			})
		}
	}
}

func TestRetryRecoversAfterTransientFailure(t *testing.T) {
	c, tr, ft := testClient(t, respond(500, serverErrMsg), respond(503, ""), respond(200, verificationJSON))
	got, err := c.Verifications.Get(context.Background(), vid)
	if err != nil || got.ID != vid {
		t.Fatalf("got %v, %v", got, err)
	}
	if len(tr.Seen()) != 3 {
		t.Fatalf("%d attempts", len(tr.Seen()))
	}
	// Linear backoff: 1 s then 2 s.
	s := ft.Sleeps()
	if len(s) != 2 || s[0] != time.Second || s[1] != 2*time.Second {
		t.Fatalf("sleeps %v", s)
	}
}

func TestRetryTableTransportErrors(t *testing.T) {
	type row struct {
		name   string
		step   step
		never  bool // certainly not sent
		isHTTP bool
	}
	rows := []row{
		{"dial refused", failWith(dialRefused()), true, false},
		{"dial timeout", failWith(dialTimeoutErr()), true, false},
		{"dns failure", failWith(dnsFailure()), true, false},
		{"bare dns error", failWith(dnsOnly()), true, false},
		{"dropped connection", failWith(dropped()), false, false},
		{"attempt timeout", attemptTimeout(), false, false},
	}
	for _, kind := range callKinds() {
		for _, r := range rows {
			t.Run(kind.name+" "+r.name, func(t *testing.T) {
				c, tr, _ := testClient(t, r.step)
				c.core.timeout = 20 * time.Millisecond
				err := kind.run(c)
				var te *TransportError
				if !errors.As(err, &te) {
					t.Fatalf("error %v is not a TransportError", err)
				}
				want := 1
				if kind.safe || r.never {
					want = 3
				}
				if got := len(tr.Seen()); got != want {
					t.Fatalf("%d attempts, want %d", got, want)
				}
			})
		}
	}
}

func TestAttemptTimeoutIsADeadlineError(t *testing.T) {
	c, _, _ := testClient(t, attemptTimeout())
	c.core.timeout = 10 * time.Millisecond
	c.core.retryAttempts = 1
	_, err := c.Verifications.Get(context.Background(), vid)
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("%v does not wrap DeadlineExceeded", err)
	}
}

func TestRetryAfterHeaders(t *testing.T) {
	t.Run("seconds", func(t *testing.T) {
		c, tr, ft := testClient(t, respond(429, rateLimit, "Retry-After", "7"), respond(200, verificationJSON))
		if _, err := c.Verifications.Get(context.Background(), vid); err != nil {
			t.Fatal(err)
		}
		if len(tr.Seen()) != 2 || ft.Sleeps()[0] != 7*time.Second {
			t.Fatalf("attempts %d sleeps %v", len(tr.Seen()), ft.Sleeps())
		}
	})
	t.Run("http date", func(t *testing.T) {
		date := newFakeTime().Now().Add(12 * time.Second).UTC().Format(http.TimeFormat)
		c, _, ft := testClient(t, respond(429, rateLimit, "Retry-After", date), respond(200, verificationJSON))
		if _, err := c.Verifications.Get(context.Background(), vid); err != nil {
			t.Fatal(err)
		}
		if got := ft.Sleeps()[0]; got != 12*time.Second {
			t.Fatalf("slept %v", got)
		}
	})
	t.Run("above sixty seconds returns at once", func(t *testing.T) {
		c, tr, _ := testClient(t, respond(429, rateLimit, "Retry-After", "61"))
		_, err := c.Verifications.Get(context.Background(), vid)
		var apiErr *APIError
		if !errors.As(err, &apiErr) || apiErr.RetryAfter != 61*time.Second || !errors.Is(err, ErrRateLimited) {
			t.Fatalf("%v", err)
		}
		if len(tr.Seen()) != 1 {
			t.Fatalf("%d attempts", len(tr.Seen()))
		}
	})
	t.Run("exactly sixty is waited for", func(t *testing.T) {
		c, tr, _ := testClient(t, respond(429, rateLimit, "Retry-After", "60"), respond(200, verificationJSON))
		if _, err := c.Verifications.Get(context.Background(), vid); err != nil || len(tr.Seen()) != 2 {
			t.Fatalf("%v %d", err, len(tr.Seen()))
		}
	})
	t.Run("REAUTH_RATE_LIMITED without Retry-After returns at once", func(t *testing.T) {
		c, tr, _ := testClient(t, respond(429, reauthLimit))
		err := func() error {
			_, err := c.Verifications.Create(context.Background(), CreateVerificationParams{ReferenceVerificationID: vid})
			return err
		}()
		var apiErr *APIError
		if !errors.As(err, &apiErr) || apiErr.Code != "REAUTH_RATE_LIMITED" || len(tr.Seen()) != 1 {
			t.Fatalf("%v, %d attempts", err, len(tr.Seen()))
		}
	})
	t.Run("a 429 with no code is retried", func(t *testing.T) {
		c, tr, _ := testClient(t, respond(429, ""), respond(200, verificationJSON))
		if _, err := c.Verifications.Get(context.Background(), vid); err != nil || len(tr.Seen()) != 2 {
			t.Fatalf("%v %d", err, len(tr.Seen()))
		}
	})
	t.Run("409 idempotency in progress waits for Retry-After", func(t *testing.T) {
		c, tr, ft := testClient(t, respond(409, inProgress, "Retry-After", "3"), respond(201, createdJSON))
		out, err := c.Verifications.Create(context.Background(), CreateVerificationParams{}, WithIdempotencyKey("key-1"))
		if err != nil || out.URL == "" {
			t.Fatalf("%v %v", out, err)
		}
		seen := tr.Seen()
		if len(seen) != 2 || ft.Sleeps()[0] != 3*time.Second {
			t.Fatalf("attempts %d sleeps %v", len(seen), ft.Sleeps())
		}
		if seen[0].Header.Get("Idempotency-Key") != "key-1" || seen[1].Header.Get("Idempotency-Key") != "key-1" {
			t.Fatal("the key changed between attempts")
		}
	})
	t.Run("409 idempotency in progress without a key is not retried", func(t *testing.T) {
		c, tr, _ := testClient(t, respond(409, inProgress))
		if err := c.Verifications.Submit(context.Background(), vid); !errors.Is(err, ErrConflict) || len(tr.Seen()) != 1 {
			t.Fatalf("%v %d", err, len(tr.Seen()))
		}
	})
}

func TestKeyedCallsKeepTheKeyAndResignEveryAttempt(t *testing.T) {
	c, tr, _ := testClient(t, respond(500, serverErrMsg), respond(500, serverErrMsg), respond(201, createdJSON))
	if _, err := c.Verifications.Create(context.Background(), CreateVerificationParams{ExternalID: "o-1"}); err != nil {
		t.Fatal(err)
	}
	seen := tr.Seen()
	if len(seen) != 3 {
		t.Fatalf("%d attempts", len(seen))
	}
	key := seen[0].Header.Get("Idempotency-Key")
	if len(key) != 36 || key[14] != '4' {
		t.Fatalf("key %q is not a UUID v4", key)
	}
	sigs := map[string]bool{}
	stamps := map[string]bool{}
	for _, s := range seen {
		if s.Header.Get("Idempotency-Key") != key {
			t.Fatal("key changed")
		}
		sigs[s.Header.Get("X-HMAC-Signature")] = true
		stamps[s.Header.Get("X-Timestamp")] = true
		if string(s.Body) != string(seen[0].Body) {
			t.Fatal("body changed")
		}
	}
	if len(sigs) != 3 || len(stamps) != 3 {
		t.Fatalf("signatures %d, timestamps %d: every attempt must sign anew", len(sigs), len(stamps))
	}
}

func TestIdempotencyKeyValidation(t *testing.T) {
	c, tr, _ := testClient(t, respond(201, createdJSON))
	for _, key := range []string{"has space", "tab\t", "café", strings.Repeat("a", 256), "line\nbreak"} {
		_, err := c.Verifications.Create(context.Background(), CreateVerificationParams{}, WithIdempotencyKey(key))
		var ce *ConfigError
		if !errors.As(err, &ce) {
			t.Errorf("%q: %v", key, err)
		}
	}
	if len(tr.Seen()) != 0 {
		t.Fatal("a request was sent")
	}
	if _, err := c.Verifications.Create(context.Background(), CreateVerificationParams{}, WithIdempotencyKey(strings.Repeat("a", 255))); err != nil {
		t.Fatal(err)
	}
	// Two creates without a key get different keys.
	_, _ = c.Verifications.Create(context.Background(), CreateVerificationParams{})
	_, _ = c.Verifications.Create(context.Background(), CreateVerificationParams{})
	seen := tr.Seen()
	if seen[1].Header.Get("Idempotency-Key") == seen[2].Header.Get("Idempotency-Key") {
		t.Fatal("keys repeat across calls")
	}
}

func TestClockSkewIsLearnedAndUsed(t *testing.T) {
	ft := newFakeTime()
	ahead := ft.Now().Add(10 * time.Minute).UTC().Format(http.TimeFormat)
	c, tr, _ := testClient(t,
		respond(401, outOfRange, "Date", ahead),
		respond(200, verificationJSON),
	)
	if _, err := c.Verifications.Get(context.Background(), vid); err != nil {
		t.Fatal(err)
	}
	seen := tr.Seen()
	if len(seen) != 2 {
		t.Fatalf("%d attempts", len(seen))
	}
	t1, t2 := seen[0].Header.Get("X-Timestamp"), seen[1].Header.Get("X-Timestamp")
	if t1 == t2 {
		t.Fatalf("the resend used the same timestamp %s", t1)
	}
	// A later call uses the learned offset without another refusal.
	if _, err := c.Verifications.Get(context.Background(), vid); err != nil {
		t.Fatal(err)
	}
	seen = tr.Seen()
	if seen[2].Header.Get("X-Timestamp")[:7] != t2[:7] {
		t.Fatalf("offset not kept: %s vs %s", seen[2].Header.Get("X-Timestamp"), t2)
	}
}

func TestClockSkewResendsOnce(t *testing.T) {
	ahead := newFakeTime().Now().Add(10 * time.Minute).UTC().Format(http.TimeFormat)
	c, tr, _ := testClient(t, respond(401, outOfRange, "Date", ahead))
	_, err := c.Verifications.Get(context.Background(), vid)
	if !errors.Is(err, ErrAuthentication) {
		t.Fatalf("%v", err)
	}
	if len(tr.Seen()) != 2 {
		t.Fatalf("%d attempts, want 2 (one resend)", len(tr.Seen()))
	}
}

func TestClockSkewWithoutDateHeaderIsReturned(t *testing.T) {
	c, tr, _ := testClient(t, respond(401, outOfRange))
	if _, err := c.Verifications.Get(context.Background(), vid); !errors.Is(err, ErrAuthentication) || len(tr.Seen()) != 1 {
		t.Fatalf("%v %d", err, len(tr.Seen()))
	}
}

func TestClockSkewDoesNotCountAgainstRetryAttempts(t *testing.T) {
	ahead := newFakeTime().Now().Add(10 * time.Minute).UTC().Format(http.TimeFormat)
	c, tr, _ := testClient(t, respond(401, outOfRange, "Date", ahead), respond(200, verificationJSON))
	c.core.retryAttempts = 1
	if _, err := c.Verifications.Get(context.Background(), vid); err != nil || len(tr.Seen()) != 2 {
		t.Fatalf("%v %d", err, len(tr.Seen()))
	}
}

func TestReplayedRequestIsResentInANewSecond(t *testing.T) {
	c, tr, ft := testClient(t, respond(401, replayed), respond(200, ""))
	start := ft.Now()
	if err := c.Verifications.Submit(context.Background(), vid); err != nil {
		t.Fatal(err)
	}
	seen := tr.Seen()
	if len(seen) != 2 {
		t.Fatalf("%d attempts", len(seen))
	}
	if seen[0].Header.Get("X-Timestamp") == seen[1].Header.Get("X-Timestamp") {
		t.Fatal("the resend signed in the same second")
	}
	if seen[0].Header.Get("X-HMAC-Signature") == seen[1].Header.Get("X-HMAC-Signature") {
		t.Fatal("the resend repeated the signature")
	}
	if !ft.Now().After(start) {
		t.Fatal("did not wait")
	}
}

func TestReplayedRequestResendsOnceAndIsNotCounted(t *testing.T) {
	c, tr, _ := testClient(t, respond(401, replayed))
	c.core.retryAttempts = 1
	err := c.Verifications.Submit(context.Background(), vid)
	var apiErr *APIError
	if !errors.As(err, &apiErr) || apiErr.Code != "REPLAYED_REQUEST" {
		t.Fatalf("%v", err)
	}
	if len(tr.Seen()) != 2 {
		t.Fatalf("%d attempts: one resend, then the second replay is returned", len(tr.Seen()))
	}
}

func TestReplayedGETIsNotResent(t *testing.T) {
	c, tr, _ := testClient(t, respond(401, replayed))
	if _, err := c.Verifications.Get(context.Background(), vid); err == nil || len(tr.Seen()) != 1 {
		t.Fatalf("%v %d", err, len(tr.Seen()))
	}
}

func TestEveryReattemptOfAPostSignsInANewSecond(t *testing.T) {
	c, tr, _ := testClient(t, respond(429, rateLimit), respond(429, rateLimit), respond(200, ""))
	// A tiny backoff would stay inside one second; the SDK must wait for the next.
	c.core.retryDelay = time.Millisecond
	if err := c.Verifications.Submit(context.Background(), vid); err != nil {
		t.Fatal(err)
	}
	seen := tr.Seen()
	for i := 1; i < len(seen); i++ {
		if seen[i].Header.Get("X-Timestamp") == seen[i-1].Header.Get("X-Timestamp") {
			t.Fatalf("attempt %d reused second %s", i, seen[i].Header.Get("X-Timestamp"))
		}
	}
}

func TestFrozenClockDoesNotHang(t *testing.T) {
	tr := &scriptTransport{steps: []step{respondFresh(429, rateLimit), respondFresh(200, "")}}
	c, err := NewClient(Config{APIKey: testAPIKey, SecretKey: testSecretKey, HTTPClient: &http.Client{Transport: tr},
		Clock: func() time.Time { return time.Unix(1_800_000_000, 0) }})
	if err != nil {
		t.Fatal(err)
	}
	var slept int
	c.core.sleep = func(ctx context.Context, d time.Duration) error { slept++; return nil }
	if err := c.Verifications.Submit(context.Background(), vid); err != nil {
		t.Fatal(err)
	}
	if slept > 3 {
		t.Fatalf("slept %d times on a frozen clock", slept)
	}
}

func TestContextCancelledDuringBackoff(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	c, tr, _ := testClient(t, respond(500, serverErrMsg))
	c.core.sleep = func(ctx context.Context, d time.Duration) error {
		cancel()
		return ctx.Err()
	}
	_, err := c.Verifications.Get(ctx, vid)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("%v", err)
	}
	if len(tr.Seen()) != 1 {
		t.Fatalf("%d attempts after cancel", len(tr.Seen()))
	}
}

func TestContextCancelledDuringAnAttempt(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	c, tr, _ := testClient(t, step{fn: func(r *http.Request) (*http.Response, error) {
		cancel()
		<-r.Context().Done()
		return nil, &url.Error{Op: "Get", URL: "x", Err: r.Context().Err()}
	}})
	_, err := c.Verifications.Get(ctx, vid)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("%v", err)
	}
	if len(tr.Seen()) != 1 {
		t.Fatalf("%d attempts: a cancelled call must not be retried", len(tr.Seen()))
	}
}

func TestContextAlreadyCancelledSendsNothing(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	c, tr, _ := testClient(t, respond(200, verificationJSON))
	if _, err := c.Verifications.Get(ctx, vid); !errors.Is(err, context.Canceled) || len(tr.Seen()) != 0 {
		t.Fatalf("%v %d", err, len(tr.Seen()))
	}
}

func TestErrorBodyShapes(t *testing.T) {
	cases := []struct {
		name, body string
		status     int
		code, msg  string
		fields     map[string][]string
		sentinel   error
	}{
		{"error object", `{"error":{"code":"SUBMIT_FAILED","message":"cannot submit","extra":1}}`, 422, "SUBMIT_FAILED", "cannot submit", nil, ErrValidation},
		{"flat", `{"code":"PAYMENT_METHOD_REQUIRED","message":"add a card"}`, 402, "PAYMENT_METHOD_REQUIRED", "add a card", nil, ErrPaymentRequired},
		{"laravel validation", `{"message":"The status field is invalid.","errors":{"status":["Bad value"]}}`, 422, "", "The status field is invalid.", map[string][]string{"status": {"Bad value"}}, ErrValidation},
		{"message only", `{"message":"This action is unauthorized."}`, 403, "", "This action is unauthorized.", nil, ErrPermissionDenied},
		{"not json", `<html>oops</html>`, 500, "", "HTTP 500: <html>oops</html>", nil, ErrServer},
		{"empty", ``, 404, "", "HTTP 404", nil, ErrNotFound},
		{"401", `{"error":{"code":"INVALID_API_KEY","message":"bad key"}}`, 401, "INVALID_API_KEY", "bad key", nil, ErrAuthentication},
		{"409", `{"error":{"code":"ERASURE_IN_PROGRESS","message":"later"}}`, 409, "ERASURE_IN_PROGRESS", "later", nil, ErrConflict},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c, _, _ := testClient(t, respond(tc.status, tc.body))
			c.core.retryAttempts = 1
			_, err := c.Verifications.Get(context.Background(), vid)
			var apiErr *APIError
			if !errors.As(err, &apiErr) {
				t.Fatalf("%v", err)
			}
			if apiErr.StatusCode != tc.status || apiErr.Code != tc.code || apiErr.Message != tc.msg {
				t.Fatalf("got %d %q %q", apiErr.StatusCode, apiErr.Code, apiErr.Message)
			}
			if tc.fields != nil && apiErr.ValidationErrors["status"][0] != tc.fields["status"][0] {
				t.Fatalf("fields %v", apiErr.ValidationErrors)
			}
			if !errors.Is(err, tc.sentinel) {
				t.Fatalf("%v is not %v", err, tc.sentinel)
			}
			if errors.Is(err, ErrUnexpectedResponse) {
				t.Fatal("an API error is not an unexpected response")
			}
			if apiErr.Method != "GET" || apiErr.Path != "/v1/verifications/"+vid || apiErr.ResponseBody != tc.body {
				t.Fatalf("%s %s", apiErr.Method, apiErr.Path)
			}
			if !strings.Contains(err.Error(), "HTTP "+strings.SplitN(apiErr.Error(), "HTTP ", 2)[1][:3]) {
				t.Fatal("message lacks the status")
			}
		})
	}
}

func TestEverySentinelMatchesOnlyItsStatus(t *testing.T) {
	sentinels := map[error]int{
		ErrAuthentication: 401, ErrPaymentRequired: 402, ErrPermissionDenied: 403, ErrNotFound: 404,
		ErrConflict: 409, ErrValidation: 422, ErrRateLimited: 429, ErrServer: 500,
	}
	for target, status := range sentinels {
		for _, other := range []int{401, 402, 403, 404, 409, 422, 429, 500, 503} {
			e := &APIError{StatusCode: other}
			want := other == status || (status == 500 && other >= 500)
			if errors.Is(e, target) != want {
				t.Errorf("status %d vs %v: got %v", other, target, !want)
			}
		}
	}
}

func TestNonJSONSuccessIsAnUnexpectedResponse(t *testing.T) {
	c, _, _ := testClient(t, respond(200, "<!doctype html><html></html>", "Content-Type", "text/html"))
	_, err := c.Workspace.Get(context.Background())
	if !errors.Is(err, ErrUnexpectedResponse) {
		t.Fatalf("%v", err)
	}
	if !strings.Contains(err.Error(), "BaseURL") {
		t.Fatalf("message does not mention BaseURL: %v", err)
	}
	// The same for a call that expects no body.
	if err := c.Verifications.Submit(context.Background(), vid); !errors.Is(err, ErrUnexpectedResponse) {
		t.Fatalf("submit: %v", err)
	}
}

func TestEmptySuccessWhereAStructIsPromised(t *testing.T) {
	c, _, _ := testClient(t, respond(200, ""))
	if _, err := c.Workspace.Get(context.Background()); !errors.Is(err, ErrUnexpectedResponse) {
		t.Fatalf("%v", err)
	}
	// Empty is fine where nothing is promised.
	if err := c.Verifications.Submit(context.Background(), vid); err != nil {
		t.Fatal(err)
	}
	// 204 too.
	c, _, _ = testClient(t, respond(204, ""))
	if err := c.WebhookSubscriptions.Delete(context.Background(), "sub_1"); err != nil {
		t.Fatal(err)
	}
}

func TestEmptyIDsAreRefusedBeforeSending(t *testing.T) {
	c, tr, _ := testClient(t, respond(200, "{}"))
	ctx := context.Background()
	_, e1 := c.Verifications.Get(ctx, "")
	e2 := c.Verifications.Submit(ctx, "")
	e3 := c.WebhookSubscriptions.Delete(ctx, "")
	_, e4 := c.Verifications.Document(ctx, "")
	_, e5 := c.Verifications.DownloadMedia(ctx, vid, "")
	for i, e := range []error{e1, e2, e3, e4, e5} {
		var ce *ConfigError
		if !errors.As(e, &ce) {
			t.Errorf("case %d: %v", i, e)
		}
	}
	if len(tr.Seen()) != 0 {
		t.Fatal("a request was sent")
	}
}

func TestRequestShape(t *testing.T) {
	c, tr, ft := testClient(t, respond(201, createdJSON))
	_, err := c.Verifications.Create(context.Background(), CreateVerificationParams{
		CallbackURL: "https://example.com/hook?a=1&b=<2>", ExternalID: "order-42",
	})
	if err != nil {
		t.Fatal(err)
	}
	r := tr.Seen()[0]
	if r.Method != "POST" || r.RequestURI != "/v1/verifications" && !strings.HasSuffix(r.RequestURI, "/v1/verifications") {
		t.Fatalf("%s %s", r.Method, r.RequestURI)
	}
	if got := string(r.Body); got != `{"callback_url":"https://example.com/hook?a=1&b=<2>","external_id":"order-42"}` {
		t.Fatalf("body %s (HTML must not be escaped)", got)
	}
	for k, want := range map[string]string{
		"X-Api-Key":    testAPIKey,
		"Content-Type": "application/json",
		"Accept":       "application/json",
		"X-Timestamp":  "1796551200",
	} {
		if got := r.Header.Get(k); got != want {
			t.Errorf("%s = %q, want %q", k, got, want)
		}
	}
	if r.Header.Get("X-Proofage-Sdk") != "go/"+Version {
		t.Errorf("sdk header %q", r.Header.Get("X-Proofage-Sdk"))
	}
	if !strings.HasPrefix(r.Header.Get("User-Agent"), "ProofAge-Go/"+Version) {
		t.Errorf("user agent %q", r.Header.Get("User-Agent"))
	}
	if len(r.Header.Get("X-Hmac-Signature")) != 64 {
		t.Errorf("signature %q", r.Header.Get("X-Hmac-Signature"))
	}
	_ = ft
	for k := range r.Header {
		for _, v := range r.Header[k] {
			if strings.Contains(v, testSecretKey) {
				t.Fatalf("the secret is in header %s", k)
			}
		}
	}
}

func TestEmptyBodySendsNoBodyAndNoContentType(t *testing.T) {
	c, tr, _ := testClient(t, respond(200, ""))
	if err := c.Verifications.Submit(context.Background(), vid); err != nil {
		t.Fatal(err)
	}
	r := tr.Seen()[0]
	if len(r.Body) != 0 || r.Header.Get("Content-Type") != "" {
		t.Fatalf("body %q content-type %q", r.Body, r.Header.Get("Content-Type"))
	}
	// An all-empty params struct is {} and sends nothing either.
	c, tr, _ = testClient(t, respond(204, ""))
	if err := c.Verifications.BlockFace(context.Background(), vid, BlockFaceParams{}); err != nil {
		t.Fatal(err)
	}
	if len(tr.Seen()[0].Body) != 0 {
		t.Fatalf("body %q", tr.Seen()[0].Body)
	}
}

func TestListQueryIsNormalisedOnTheWire(t *testing.T) {
	c, tr, _ := testClient(t, respond(200, `{"data":[],"next_cursor":null}`))
	_, err := c.Verifications.List(context.Background(), ListVerificationsParams{
		Status: []VerificationStatus{StatusApproved, StatusDeclined}, ExternalID: "a b&c", Limit: 10, Cursor: "cur/sor==",
	})
	if err != nil {
		t.Fatal(err)
	}
	want := "/v1/verifications?cursor=cur%2Fsor%3D%3D&external_id=a%20b%26c&limit=10&status=approved%2Cdeclined"
	if got := tr.Seen()[0].RequestURI; got != want {
		t.Fatalf("got  %s\nwant %s", got, want)
	}
	c, tr, _ = testClient(t, respond(200, `{"data":[],"next_cursor":null}`))
	if _, err := c.Verifications.List(context.Background(), ListVerificationsParams{}); err != nil {
		t.Fatal(err)
	}
	if got := tr.Seen()[0].RequestURI; got != "/v1/verifications" {
		t.Fatalf("empty params left a query: %s", got)
	}
}

func TestDoSignsAnyEndpointAndDecodes(t *testing.T) {
	c, tr, _ := testClient(t, respond(200, `{"hello":"world","n":3}`))
	var out struct {
		Hello string `json:"hello"`
		N     int    `json:"n"`
	}
	err := c.Do(context.Background(), "POST", "things/1", map[string]string{"b": "2", "a": "x y"}, map[string]any{"k": "<v>"}, &out)
	if err != nil || out.Hello != "world" || out.N != 3 {
		t.Fatalf("%v %+v", err, out)
	}
	r := tr.Seen()[0]
	if r.RequestURI != "/v1/things/1?a=x%20y&b=2" || string(r.Body) != `{"k":"<v>"}` {
		t.Fatalf("%s %s", r.RequestURI, r.Body)
	}
	// Raw JSON is sent as given; invalid raw JSON is refused before sending.
	raw := []byte(`{"a":  1}`)
	if err := c.Do(context.Background(), "POST", "things", nil, raw, nil); err != nil {
		t.Fatal(err)
	}
	if got := string(tr.Seen()[1].Body); got != `{"a":  1}` {
		t.Fatalf("raw body changed: %s", got)
	}
	if err := c.Do(context.Background(), "POST", "things", nil, []byte(`{nope`), nil); err == nil {
		t.Fatal("invalid raw JSON accepted")
	}
	if len(tr.Seen()) != 2 {
		t.Fatal("invalid JSON was sent")
	}
}

func TestBaseURLPrefixIsOnTheWireButNotSigned(t *testing.T) {
	tr := &scriptTransport{steps: []step{respondFresh(200, verificationJSON)}}
	ft := newFakeTime()
	c, err := NewClient(Config{APIKey: testAPIKey, SecretKey: testSecretKey, BaseURL: "https://gw.example.com/proofage-proxy/v1/",
		HTTPClient: &http.Client{Transport: tr}, Clock: ft.Now})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.Verifications.Get(context.Background(), vid); err != nil {
		t.Fatal(err)
	}
	r := tr.Seen()[0]
	if r.RequestURI != "/proofage-proxy/v1/verifications/"+vid {
		t.Fatalf("request uri %s", r.RequestURI)
	}
	ts := r.Header.Get("X-Timestamp")
	want := signForTest(ts + ".GET/v1/verifications/" + vid)
	if r.Header.Get("X-Hmac-Signature") != want {
		t.Fatal("the signature must cover /v1/... only, without the proxy prefix")
	}
}

func TestRedirectsAreNotFollowed(t *testing.T) {
	var hits int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits++
		if r.URL.Path == "/elsewhere" {
			t.Error("the redirect was followed")
		}
		http.Redirect(w, r, "/elsewhere", http.StatusFound)
	}))
	defer srv.Close()
	c, err := NewClient(Config{APIKey: testAPIKey, SecretKey: testSecretKey, BaseURL: srv.URL, RetryAttempts: 1})
	if err != nil {
		t.Fatal(err)
	}
	_, err = c.Workspace.Get(context.Background())
	if !errors.Is(err, ErrUnexpectedResponse) {
		t.Fatalf("%v", err)
	}
	if hits != 1 {
		t.Fatalf("%d hits", hits)
	}
}

func TestReplacedDefaultTransportDoesNotPanic(t *testing.T) {
	old := http.DefaultTransport
	defer func() { http.DefaultTransport = old }()
	var used bool
	http.DefaultTransport = roundTripFunc(func(r *http.Request) (*http.Response, error) {
		used = true
		return respond(200, `{"id":"w"}`).resp, nil
	})
	c, err := NewClient(Config{APIKey: testAPIKey, SecretKey: testSecretKey})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.Workspace.Get(context.Background()); err != nil || !used {
		t.Fatalf("%v used=%v", err, used)
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestConcurrentUseWhileOffsetIsLearned(t *testing.T) {
	ft := newFakeTime()
	serverNow := ft.Now().Add(10 * time.Minute)
	ahead := serverNow.UTC().Format(http.TimeFormat)
	tr := roundTripFunc(func(r *http.Request) (*http.Response, error) {
		ts, _ := strconv.ParseInt(r.Header.Get("X-Timestamp"), 10, 64)
		if d := serverNow.Unix() - ts; d > 300 || d < -300 {
			return respond(401, outOfRange, "Date", ahead).resp, nil
		}
		return respond(200, verificationJSON).resp, nil
	})
	c, err := NewClient(Config{APIKey: testAPIKey, SecretKey: testSecretKey, HTTPClient: &http.Client{Transport: tr}, Clock: ft.Now})
	if err != nil {
		t.Fatal(err)
	}
	c.core.sleep = func(ctx context.Context, d time.Duration) error { return nil }
	var wg sync.WaitGroup
	errs := make(chan error, 50)
	for i := 0; i < 50; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, err := c.Verifications.Get(context.Background(), vid)
			errs <- err
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Error(err)
		}
	}
}

func TestDownloadStreamStaysReadableAfterReturn(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "image/jpeg")
		w.WriteHeader(200)
		w.(http.Flusher).Flush()
		time.Sleep(250 * time.Millisecond) // longer than Timeout, after the headers
		_, _ = w.Write([]byte("IMAGEBYTES"))
	}))
	defer srv.Close()
	c, err := NewClient(Config{APIKey: testAPIKey, SecretKey: testSecretKey, BaseURL: srv.URL, Timeout: 100 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	rc, err := c.Verifications.DownloadMedia(context.Background(), vid, "m1")
	if err != nil {
		t.Fatal(err)
	}
	defer rc.Close()
	data, err := io.ReadAll(rc)
	if err != nil || string(data) != "IMAGEBYTES" {
		t.Fatalf("%q %v", data, err)
	}
}

func TestDownloadWaitForHeadersIsBoundedByTimeout(t *testing.T) {
	release := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-release:
		case <-r.Context().Done():
		}
	}))
	defer srv.Close()
	defer close(release)
	c, err := NewClient(Config{APIKey: testAPIKey, SecretKey: testSecretKey, BaseURL: srv.URL, Timeout: 80 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	_, err = c.Verifications.DownloadMedia(context.Background(), vid, "m1")
	var te *TransportError
	if !errors.As(err, &te) || !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("%v", err)
	}
	if time.Since(start) > 3*time.Second {
		t.Fatal("did not time out")
	}
}

func TestDownloadNeverRetriesAStatusButResendsOnSkew(t *testing.T) {
	c, tr, _ := testClient(t, respond(500, serverErrMsg))
	if _, err := c.Verifications.DownloadMedia(context.Background(), vid, "m1"); !errors.Is(err, ErrServer) || len(tr.Seen()) != 1 {
		t.Fatalf("%v %d", err, len(tr.Seen()))
	}
	c, tr, _ = testClient(t, respond(429, rateLimit))
	if _, err := c.Verifications.DownloadMedia(context.Background(), vid, "m1"); !errors.Is(err, ErrRateLimited) || len(tr.Seen()) != 1 {
		t.Fatalf("%v %d", err, len(tr.Seen()))
	}
	ahead := newFakeTime().Now().Add(10 * time.Minute).UTC().Format(http.TimeFormat)
	c, tr, _ = testClient(t, respond(401, outOfRange, "Date", ahead), respond(200, "BYTES", "Content-Type", "image/jpeg"))
	rc, err := c.Verifications.DownloadMedia(context.Background(), vid, "m1")
	if err != nil {
		t.Fatal(err)
	}
	data, _ := io.ReadAll(rc)
	rc.Close()
	seen := tr.Seen()
	if string(data) != "BYTES" || len(seen) != 2 || seen[0].Header.Get("X-Timestamp") == seen[1].Header.Get("X-Timestamp") {
		t.Fatalf("%q %d", data, len(seen))
	}
	if seen[0].Header.Get("Accept") != "application/json, */*;q=0.8" {
		t.Fatalf("accept %q", seen[0].Header.Get("Accept"))
	}
}

func TestDoRefusesEndpointsThatWouldSignOtherThanTheySend(t *testing.T) {
	c, tr, _ := testClient(t, respond(200, `{}`))
	for _, ep := range []string{"verifications#frag", "verifications?b=2&a=1", "verifications/../submit", "a/./b", "a/%2e%2E/b", "..", "a b", "a\\b", "x\n"} {
		err := c.Do(context.Background(), "GET", ep, nil, nil, nil)
		var ce *ConfigError
		if !errors.As(err, &ce) {
			t.Errorf("%q: %v", ep, err)
		}
	}
	if len(tr.Seen()) != 0 {
		t.Fatal("a request was sent")
	}
	if err := c.Do(context.Background(), "GET", "/a/b..c/.hidden/%2Fx", nil, nil, nil); err != nil {
		t.Fatal(err)
	}
}

func TestDotSegmentIDsAreRefused(t *testing.T) {
	c, tr, _ := testClient(t, respond(200, `{}`))
	ctx := context.Background()
	for _, id := range []string{".", "..", "%2e%2E"} {
		_, e1 := c.Verifications.Get(ctx, id)
		e2 := c.Verifications.Submit(ctx, id)
		_, e3 := c.Verifications.DownloadMedia(ctx, vid, id)
		e4 := c.WebhookSubscriptions.Delete(ctx, id)
		for _, e := range []error{e1, e2, e3, e4} {
			var ce *ConfigError
			if !errors.As(e, &ce) {
				t.Errorf("%q: %v", id, e)
			}
		}
	}
	if len(tr.Seen()) != 0 {
		t.Fatal("a request was sent")
	}
}

func TestVersionIsValidated(t *testing.T) {
	for _, v := range []string{"v 1", "v1/x", "v1?x", ".", "..", "vé", "v1#"} {
		if _, err := NewClient(Config{APIKey: "a", SecretKey: "secret_key_for_tests", Version: v}); err == nil {
			t.Errorf("%q accepted", v)
		}
	}
	for _, v := range []string{"v1", "v2.1", "2026-01_beta"} {
		if _, err := NewClient(Config{APIKey: "a", SecretKey: "secret_key_for_tests", Version: v}); err != nil {
			t.Errorf("%q: %v", v, err)
		}
	}
}

func TestDeterministicFailuresAreNotRetried(t *testing.T) {
	// A request that cannot be built.
	c, tr, ft := testClient(t, respond(200, `{}`))
	err := c.Do(context.Background(), "BAD METHOD", "x", nil, nil, nil)
	var te *TransportError
	if !errors.As(err, &te) || len(tr.Seen()) != 0 || len(ft.Sleeps()) != 0 {
		t.Fatalf("%v seen=%d sleeps=%v", err, len(tr.Seen()), ft.Sleeps())
	}
	// An answer over the size cap.
	huge := step{fn: func(r *http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: 200, Header: http.Header{}, Body: io.NopCloser(io.LimitReader(zeroReader{}, maxResponseBytes+10)), Request: r}, nil
	}}
	c, tr, ft = testClient(t, huge)
	_, err = c.Verifications.Get(context.Background(), vid)
	if !errors.As(err, &te) || len(tr.Seen()) != 1 || len(ft.Sleeps()) != 0 {
		t.Fatalf("%v seen=%d sleeps=%v", err, len(tr.Seen()), ft.Sleeps())
	}
}

type zeroReader struct{}

func (zeroReader) Read(p []byte) (int, error) { clear(p); return len(p), nil }

func TestDoRefusesEndpointsNetHTTPWouldReencode(t *testing.T) {
	c, tr, _ := testClient(t, respond(200, `{}`))
	for _, ep := range []string{"a|b", "café", `a"b`, "a<b", "a>b", "a^b", "a`b", "a{b", "a}b", "a%zz", "a%"} {
		var ce *ConfigError
		if err := c.Do(context.Background(), "GET", ep, nil, nil, nil); !errors.As(err, &ce) {
			t.Errorf("%q: %v", ep, err)
		}
	}
	if err := c.Do(context.Background(), "", "x", nil, nil, nil); err == nil {
		t.Error("an empty method was accepted")
	}
	if len(tr.Seen()) != 0 {
		t.Fatal("a request was sent")
	}
	for _, ep := range []string{"a%7Cb", "caf%C3%A9", "a%2Fb/c:d@e", "x,y;z=1&w+v"} {
		if err := c.Do(context.Background(), "GET", ep, nil, nil, nil); err != nil {
			t.Errorf("%q: %v", ep, err)
		}
	}
}

func TestRetryAfterCapDefaultsTo60Seconds(t *testing.T) {
	t.Setenv("PROOFAGE_RETRY_AFTER_CAP", "")
	c, _, _ := testClient(t, respond(200, verificationJSON))
	if c.core.retryAfterCap != 60*time.Second {
		t.Fatalf("%v", c.core.retryAfterCap)
	}
}

func TestANegativeRetryAfterCapIsAConfigError(t *testing.T) {
	_, err := NewClient(Config{APIKey: testAPIKey, SecretKey: testSecretKey, RetryAfterCap: -time.Second})
	var cfgErr *ConfigError
	if !errors.As(err, &cfgErr) || cfgErr.Field != "RetryAfterCap" {
		t.Fatalf("%v", err)
	}
}

func TestRetryAfterCapIsReadFromTheEnvironment(t *testing.T) {
	t.Setenv("PROOFAGE_RETRY_AFTER_CAP", "5")
	c, err := NewClient(Config{APIKey: testAPIKey, SecretKey: testSecretKey})
	if err != nil || c.core.retryAfterCap != 5*time.Second {
		t.Fatalf("%v %v", c, err)
	}
	// The Config field wins over the environment.
	c, err = NewClient(Config{APIKey: testAPIKey, SecretKey: testSecretKey, RetryAfterCap: 9 * time.Second})
	if err != nil || c.core.retryAfterCap != 9*time.Second {
		t.Fatalf("%v %v", c, err)
	}
	for _, bad := range []string{"soon", "-3", "1.5", "5s"} {
		t.Setenv("PROOFAGE_RETRY_AFTER_CAP", bad)
		_, err := NewClient(Config{APIKey: testAPIKey, SecretKey: testSecretKey})
		var cfgErr *ConfigError
		if !errors.As(err, &cfgErr) || cfgErr.Field != "RetryAfterCap" {
			t.Errorf("%q: %v", bad, err)
		}
	}
}

func TestALowerCapReturnsA429Sooner(t *testing.T) {
	c, tr, ft := fixtureClient(t, Config{RetryAfterCap: 5 * time.Second}, respondFresh(429, rateLimit, "Retry-After", "10"))
	_, err := c.Verifications.Get(context.Background(), vid)
	var apiErr *APIError
	if !errors.Is(err, ErrRateLimited) || !errors.As(err, &apiErr) || apiErr.RetryAfter != 10*time.Second {
		t.Fatalf("%v", err)
	}
	if len(tr.Seen()) != 1 || len(ft.Sleeps()) != 0 {
		t.Fatalf("%d requests, sleeps %v", len(tr.Seen()), ft.Sleeps())
	}
}

func TestAHigherCapWaitsLonger(t *testing.T) {
	c, tr, ft := fixtureClient(t, Config{RetryAfterCap: 2 * time.Minute}, respondFresh(429, rateLimit, "Retry-After", "90"), respondFresh(200, verificationJSON))
	if _, err := c.Verifications.Get(context.Background(), vid); err != nil || len(tr.Seen()) != 2 || ft.Sleeps()[0] != 90*time.Second {
		t.Fatalf("%v %d %v", err, len(tr.Seen()), ft.Sleeps())
	}
}

func TestTheCapAlsoBoundsAKeyInProgress(t *testing.T) {
	c, tr, _ := fixtureClient(t, Config{}, respondFresh(409, inProgress, "Retry-After", "61"), respondFresh(201, createdJSON))
	_, err := c.Verifications.Create(context.Background(), CreateVerificationParams{}, WithIdempotencyKey("key-1"))
	if !errors.Is(err, ErrConflict) || len(tr.Seen()) != 1 {
		t.Fatalf("%v, %d requests", err, len(tr.Seen()))
	}
}

func TestASubSecondCapNeverWaits(t *testing.T) {
	c, tr, ft := fixtureClient(t, Config{RetryAfterCap: time.Nanosecond}, respondFresh(429, rateLimit, "Retry-After", "1"))
	if _, err := c.Verifications.Get(context.Background(), vid); !errors.Is(err, ErrRateLimited) || len(tr.Seen()) != 1 || len(ft.Sleeps()) != 0 {
		t.Fatalf("%v %d %v", err, len(tr.Seen()), ft.Sleeps())
	}
}

func TestA429WithAnyCodeButReauthIsBackedOffWithoutRetryAfter(t *testing.T) {
	other := `{"error":{"code":"SOMETHING_NEW","message":"slow down"}}`
	for _, method := range []string{"GET", "POST", "DELETE"} {
		c, tr, ft := fixtureClient(t, Config{}, respondFresh(429, other), respondFresh(200, verificationJSON))
		var err error
		switch method {
		case "GET":
			_, err = c.Verifications.Get(context.Background(), vid)
		case "POST":
			err = c.Verifications.Submit(context.Background(), vid)
		default:
			err = c.WebhookSubscriptions.Delete(context.Background(), "sub-1")
		}
		if err != nil || len(tr.Seen()) != 2 || len(ft.Sleeps()) == 0 || ft.Sleeps()[0] <= 0 {
			t.Errorf("%s: %v, %d requests, sleeps %v", method, err, len(tr.Seen()), ft.Sleeps())
		}
	}
}

func TestReauthRateLimitedIsRaisedAtOnceWithNoWaitOnEveryMethod(t *testing.T) {
	// Even if a header were present, the wait does not clear it: no retry, no wait carried.
	for _, headers := range [][]string{nil, {"Retry-After", "2"}} {
		c, tr, ft := fixtureClient(t, Config{}, respondFresh(429, reauthLimit, headers...), respondFresh(200, verificationJSON))
		_, err := c.Verifications.Get(context.Background(), vid)
		var apiErr *APIError
		if !errors.As(err, &apiErr) || !errors.Is(err, ErrRateLimited) || apiErr.RetryAfter != 0 || len(tr.Seen()) != 1 || len(ft.Sleeps()) != 0 {
			t.Errorf("headers %v: %v, %d requests", headers, err, len(tr.Seen()))
		}
	}
}

func TestRetryAfterCapOfZeroInTheEnvironmentNeverWaitsButRetryAfterZeroIsRetried(t *testing.T) {
	t.Setenv("PROOFAGE_RETRY_AFTER_CAP", "0")
	tr := &scriptTransport{steps: []step{respondFresh(429, rateLimit, "Retry-After", "1")}}
	c, err := NewClient(Config{APIKey: testAPIKey, SecretKey: testSecretKey, HTTPClient: &http.Client{Transport: tr}})
	if err != nil || c.core.retryAfterCap != 0 {
		t.Fatalf("%v %v", c, err)
	}
	if _, err := c.Verifications.Get(context.Background(), vid); !errors.Is(err, ErrRateLimited) || len(tr.Seen()) != 1 {
		t.Fatalf("%v %d", err, len(tr.Seen()))
	}
	c2, tr2, _ := fixtureClient(t, Config{}, respondFresh(429, rateLimit, "Retry-After", "0"), respondFresh(200, verificationJSON))
	c2.core.retryAfterCap = 0
	if _, err := c2.Verifications.Get(context.Background(), vid); err != nil || len(tr2.Seen()) != 2 {
		t.Fatalf("Retry-After 0 is at most any cap and is retried: %v %d", err, len(tr2.Seen()))
	}
}

func TestAnOverflowingRetryAfterCapInTheEnvironmentIsAConfigError(t *testing.T) {
	for _, v := range []string{"9223372037", "99999999999999999999"} {
		t.Setenv("PROOFAGE_RETRY_AFTER_CAP", v)
		_, err := NewClient(Config{APIKey: testAPIKey, SecretKey: testSecretKey})
		var cfgErr *ConfigError
		if !errors.As(err, &cfgErr) || cfgErr.Field != "RetryAfterCap" {
			t.Errorf("%s: %v", v, err)
		}
	}
	t.Setenv("PROOFAGE_RETRY_AFTER_CAP", "9223372036")
	if _, err := NewClient(Config{APIKey: testAPIKey, SecretKey: testSecretKey}); err != nil {
		t.Errorf("the largest whole number of seconds a Duration holds was refused: %v", err)
	}
}

func TestAWaitPastTheContextDeadlineReturnsTheRateLimitErrorAtOnce(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	c, tr, ft := fixtureClient(t, Config{}, respondFresh(429, rateLimit, "Retry-After", "30"), respondFresh(200, verificationJSON))
	_, err := c.Verifications.Get(ctx, vid)
	var apiErr *APIError
	if !errors.Is(err, ErrRateLimited) || !errors.As(err, &apiErr) || apiErr.RetryAfter != 30*time.Second || errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("%v", err)
	}
	if len(tr.Seen()) != 1 || len(ft.Sleeps()) != 0 {
		t.Fatalf("%d requests, sleeps %v", len(tr.Seen()), ft.Sleeps())
	}
	// A wait that fits in the deadline is still taken.
	ctx2, cancel2 := context.WithTimeout(context.Background(), time.Hour)
	defer cancel2()
	c, tr, _ = fixtureClient(t, Config{}, respondFresh(429, rateLimit, "Retry-After", "30"), respondFresh(200, verificationJSON))
	if _, err := c.Verifications.Get(ctx2, vid); err != nil || len(tr.Seen()) != 2 {
		t.Fatalf("%v %d", err, len(tr.Seen()))
	}
}
