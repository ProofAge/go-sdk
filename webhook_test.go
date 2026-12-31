package proofage

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/ProofAge/go-sdk/signature"
)

var webhookNow = time.Unix(1_800_000_000, 0)

func webhookOpts() WebhookOptions {
	return WebhookOptions{APIKey: testAPIKey, SecretKey: testSecretKey, Now: func() time.Time { return webhookNow }}
}

const webhookBody = `{"verification_id":"` + vid + `","event":"status.updated","status":"declined","external_id":"o-1","external_metadata":{"a":1},"reason":"document.face.mismatch","timestamp":"2026-12-06T10:00:00+00:00","fingerprint_signals":{"ip_address":"1.2.3.4"},"duplicate_detected":true,"duplicate_count":2,"duplicate_of":{"verification_id":"x","external_id":null},"manual_moderation":{"action":"decline"}}`

func webhookHeaders(body string, ts int64) http.Header {
	h := http.Header{}
	h.Set("X-HMAC-Signature", signature.SignWebhook([]byte(body), testSecretKey, ts))
	h.Set("X-Timestamp", strconv.FormatInt(ts, 10))
	h.Set("X-Auth-Client", testAPIKey)
	h.Set("X-ProofAge-Webhook-Delivery-Id", "dlv_123")
	return h
}

func wantWebhookError(t *testing.T, err error, code string, status int) {
	t.Helper()
	var we *WebhookError
	if !errors.As(err, &we) || we.Code != code || we.HTTPStatus != status {
		t.Fatalf("err %v, want %s/%d", err, code, status)
	}
}

func TestVerifyWebhookDecodesTheEvent(t *testing.T) {
	ev, err := VerifyWebhook([]byte(webhookBody), webhookHeaders(webhookBody, webhookNow.Unix()), webhookOpts())
	if err != nil {
		t.Fatal(err)
	}
	if ev.VerificationID != vid || ev.Status != StatusDeclined || ev.Event != EventStatusUpdated ||
		*ev.Reason != "document.face.mismatch" || *ev.ExternalID != "o-1" || !ev.DuplicateDetected || ev.DuplicateCount != 2 ||
		ev.FingerprintSignals.(map[string]any)["ip_address"] != "1.2.3.4" || ev.ManualModeration.(map[string]any)["action"] != "decline" || ev.Timestamp != "2026-12-06T10:00:00+00:00" {
		t.Fatalf("%+v", ev)
	}
	if ev.DeliveryID != "dlv_123" {
		t.Fatalf("delivery id %q must come from the header", ev.DeliveryID)
	}
	if string(ev.Raw) != webhookBody {
		t.Fatal("raw body not kept")
	}
}

func TestVerifyWebhookRefusals(t *testing.T) {
	body := []byte(webhookBody)
	good := func() http.Header { return webhookHeaders(webhookBody, webhookNow.Unix()) }
	cases := []struct {
		name   string
		mutate func(http.Header)
		opts   func(*WebhookOptions)
		code   string
		status int
	}{
		{"no signature", func(h http.Header) { h.Del("X-HMAC-Signature") }, nil, "MISSING_SIGNATURE", 401},
		{"no timestamp", func(h http.Header) { h.Del("X-Timestamp") }, nil, "MISSING_TIMESTAMP", 401},
		{"no auth client", func(h http.Header) { h.Del("X-Auth-Client") }, nil, "MISSING_AUTH_CLIENT", 401},
		{"wrong auth client", func(h http.Header) { h.Set("X-Auth-Client", "pk_other") }, nil, "INVALID_AUTH_CLIENT", 401},
		{"bad signature", func(h http.Header) { h.Set("X-HMAC-Signature", strings.Repeat("0", 64)) }, nil, "INVALID_SIGNATURE", 401},
		{"old timestamp", func(h http.Header) {
			h.Set("X-Timestamp", strconv.FormatInt(webhookNow.Unix()-301, 10))
			h.Set("X-HMAC-Signature", signature.SignWebhook(body, testSecretKey, webhookNow.Unix()-301))
		}, nil, "TIMESTAMP_TOO_OLD", 401},
		{"repeated signature", func(h http.Header) { h.Add("X-HMAC-Signature", "x") }, nil, "INVALID_SIGNATURE", 401},
		{"repeated timestamp", func(h http.Header) { h.Add("X-Timestamp", "1") }, nil, "INVALID_SIGNATURE", 401},
		{"repeated auth client", func(h http.Header) { h.Add("X-Auth-Client", testAPIKey) }, nil, "INVALID_SIGNATURE", 401},
		{"13-digit timestamp", func(h http.Header) { h.Set("X-Timestamp", "1800000000000") }, nil, "MISSING_TIMESTAMP", 401},
		{"signed timestamp", func(h http.Header) { h.Set("X-Timestamp", "+1800000000") }, nil, "MISSING_TIMESTAMP", 401},
		{"spaced timestamp", func(h http.Header) { h.Set("X-Timestamp", " 1800000000") }, nil, "MISSING_TIMESTAMP", 401},
		{"no keys", nil, func(o *WebhookOptions) { o.APIKey, o.SecretKey = "", "" }, "CONFIGURATION_ERROR", 500},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			clearEnv(t)
			h := good()
			if tc.mutate != nil {
				tc.mutate(h)
			}
			o := webhookOpts()
			if tc.opts != nil {
				tc.opts(&o)
			}
			_, err := VerifyWebhook(body, h, o)
			wantWebhookError(t, err, tc.code, tc.status)
		})
	}
}

func TestWebhookToleranceNeverTurnsOff(t *testing.T) {
	clearEnv(t)
	old := webhookNow.Unix() - 301
	h := webhookHeaders(webhookBody, old)
	for _, tol := range []time.Duration{0, -5 * time.Second, 300, 999 * time.Millisecond} {
		o := webhookOpts()
		o.Tolerance = tol
		_, err := VerifyWebhook([]byte(webhookBody), h, o)
		wantWebhookError(t, err, "TIMESTAMP_TOO_OLD", 401)
	}
	o := webhookOpts()
	o.Tolerance = time.Hour
	if _, err := VerifyWebhook([]byte(webhookBody), h, o); err != nil {
		t.Fatal(err)
	}
}

func TestWebhookToleranceFromEnvironment(t *testing.T) {
	clearEnv(t)
	h := webhookHeaders(webhookBody, webhookNow.Unix()-400)
	t.Setenv("PROOFAGE_WEBHOOK_TOLERANCE", "600")
	if _, err := VerifyWebhook([]byte(webhookBody), h, webhookOpts()); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{"0", "-1", "abc", "1.5", ""} {
		t.Setenv("PROOFAGE_WEBHOOK_TOLERANCE", bad)
		_, err := VerifyWebhook([]byte(webhookBody), h, webhookOpts())
		wantWebhookError(t, err, "TIMESTAMP_TOO_OLD", 401)
	}
}

func TestWebhookKeysFromEnvironment(t *testing.T) {
	clearEnv(t)
	t.Setenv("PROOFAGE_API_KEY", testAPIKey)
	t.Setenv("PROOFAGE_SECRET_KEY", testSecretKey)
	if _, err := VerifyWebhook([]byte(webhookBody), webhookHeaders(webhookBody, webhookNow.Unix()), WebhookOptions{Now: webhookOpts().Now}); err != nil {
		t.Fatal(err)
	}
}

func TestWebhookInvalidPayloadIsA400(t *testing.T) {
	for name, body := range map[string]string{
		"empty":      "",
		"array":      `[1,2]`,
		"not json":   `hello`,
		"string":     `"x"`,
		"wrong type": `{"verification_id":5}`,
		"truncated":  `{"verification_id":`,
	} {
		t.Run(name, func(t *testing.T) {
			_, err := VerifyWebhook([]byte(body), webhookHeaders(body, webhookNow.Unix()), webhookOpts())
			wantWebhookError(t, err, "INVALID_PAYLOAD", 400)
		})
	}
	// An unsigned empty body is still a signature failure, not a payload failure.
	_, err := VerifyWebhook(nil, http.Header{}, webhookOpts())
	wantWebhookError(t, err, "MISSING_SIGNATURE", 401)
}

func TestWebhookLenientTyping(t *testing.T) {
	// Unknown fields, new event kinds and loosely typed blocks never make decoding fail.
	body := `{"verification_id":"v","event":"brand.new","status":"future_status","external_id":null,"reason":null,"timestamp":"not-a-date","document":{"x":[1,2]},"extra":{"a":1}}`
	ev, err := VerifyWebhook([]byte(body), webhookHeaders(body, webhookNow.Unix()), webhookOpts())
	if err != nil || ev.Event != "brand.new" || ev.Status != "future_status" || ev.Timestamp != "not-a-date" {
		t.Fatalf("%v %+v", err, ev)
	}
}

func TestWebhookRefusesReencodedBody(t *testing.T) {
	sent := `{"verification_id":"v","status":"declined","reason":"x","fingerprint_signals":{"ip_timezone":"Europe/Berlin"},"external_metadata":{"name":"J` + "ü" + `rgen"}}`
	received := `{"verification_id":"v","status":"declined","reason":"x","fingerprint_signals":{"ip_timezone":"Europe\/Berlin"},"external_metadata":{"name":"Jürgen"}}`
	h := webhookHeaders(sent, webhookNow.Unix())
	if ev, err := VerifyWebhook([]byte(sent), h, webhookOpts()); err != nil || ev.Status != StatusDeclined {
		t.Fatalf("%v", err)
	}
	_, err := VerifyWebhook([]byte(received), h, webhookOpts())
	wantWebhookError(t, err, "INVALID_SIGNATURE", 401)
}

func TestVerifyWebhookRequestAndMaxBody(t *testing.T) {
	clearEnv(t)
	mk := func(body string) *http.Request {
		r := httptest.NewRequest("POST", "/hook", strings.NewReader(body))
		r.Header = webhookHeaders(body, webhookNow.Unix())
		return r
	}
	if ev, err := VerifyWebhookRequest(mk(webhookBody), webhookOpts()); err != nil || ev.VerificationID != vid {
		t.Fatalf("%v", err)
	}
	o := webhookOpts()
	o.MaxBodyBytes = 50
	_, err := VerifyWebhookRequest(mk(webhookBody), o)
	wantWebhookError(t, err, "PAYLOAD_TOO_LARGE", 413)
	_, err = VerifyWebhook([]byte(webhookBody), webhookHeaders(webhookBody, webhookNow.Unix()), o)
	wantWebhookError(t, err, "PAYLOAD_TOO_LARGE", 413)
	// A body of exactly the maximum passes the size check.
	o.MaxBodyBytes = int64(len(webhookBody))
	if _, err := VerifyWebhookRequest(mk(webhookBody), o); err != nil {
		t.Fatal(err)
	}
	// The default is 1 MiB: a 2 MiB signed body is refused before hashing.
	big := `{"x":"` + strings.Repeat("a", 2<<20) + `"}`
	_, err = VerifyWebhookRequest(mk(big), webhookOpts())
	wantWebhookError(t, err, "PAYLOAD_TOO_LARGE", 413)
	// A request with no body at all.
	r := httptest.NewRequest("POST", "/hook", nil)
	r.Body = nil
	_, err = VerifyWebhookRequest(r, webhookOpts())
	wantWebhookError(t, err, "MISSING_SIGNATURE", 401)
}

func TestWebhookHandlerStatusCodes(t *testing.T) {
	clearEnv(t)
	var got *WebhookEvent
	var calls int
	h := WebhookHandler(func(ctx context.Context, e *WebhookEvent) error {
		calls++
		got = e
		if e.ExternalID != nil && *e.ExternalID == "fail" {
			return errors.New("db down")
		}
		return nil
	}, webhookOpts())

	do := func(method, body string, mutate func(http.Header)) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, "/hook", strings.NewReader(body))
		r.Header = webhookHeaders(body, webhookNow.Unix())
		if mutate != nil {
			mutate(r.Header)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w
	}
	if w := do("POST", webhookBody, nil); w.Code != 200 || w.Body.Len() != 0 || got == nil || got.VerificationID != vid {
		t.Fatalf("ok: %d %q", w.Code, w.Body.String())
	}
	if w := do("PUT", webhookBody, nil); w.Code != 200 {
		t.Fatalf("the handler does not check the method: %d", w.Code)
	}
	calls = 0
	if w := do("POST", webhookBody, func(h http.Header) { h.Set("X-HMAC-Signature", "bad") }); w.Code != 401 || calls != 0 {
		t.Fatalf("bad signature: %d calls=%d", w.Code, calls)
	}
	if w := do("POST", "[]", nil); w.Code != 400 {
		t.Fatalf("invalid payload: %d", w.Code)
	}
	failBody := `{"verification_id":"v","status":"approved","external_id":"fail"}`
	if w := do("POST", failBody, nil); w.Code != 500 {
		t.Fatalf("callback error: %d", w.Code)
	}
	cfg := webhookOpts()
	cfg.APIKey, cfg.SecretKey = "", ""
	r := httptest.NewRequest("POST", "/hook", bytes.NewReader([]byte(webhookBody)))
	r.Header = webhookHeaders(webhookBody, webhookNow.Unix())
	w := httptest.NewRecorder()
	WebhookHandler(func(context.Context, *WebhookEvent) error { return nil }, cfg).ServeHTTP(w, r)
	if w.Code != 500 {
		t.Fatalf("misconfiguration: %d", w.Code)
	}
	big := httptest.NewRequest("POST", "/hook", strings.NewReader(strings.Repeat("a", 2<<20)))
	w = httptest.NewRecorder()
	h.ServeHTTP(w, big)
	if w.Code != 413 {
		t.Fatalf("oversized: %d", w.Code)
	}
}

func TestParseWebhookEvent(t *testing.T) {
	ev, err := ParseWebhookEvent([]byte(" \n" + webhookBody))
	if err != nil || ev.Status != StatusDeclined {
		t.Fatalf("%v", err)
	}
	_, err = ParseWebhookEvent(nil)
	wantWebhookError(t, err, "INVALID_PAYLOAD", 400)
}

func TestWebhookFreeFormBlocksMayBeListsOrNull(t *testing.T) {
	for _, v := range []string{`[]`, `["a"]`, `null`, `{"a":1}`} {
		body := `{"verification_id":"v","status":"declined","external_metadata":` + v + `,"manual_moderation":` + v + `,"duplicate_of":` + v +
			`,"reauth":` + v + `,"document":` + v + `,"fingerprint_signals":` + v + `}`
		ev, err := VerifyWebhook([]byte(body), webhookHeaders(body, webhookNow.Unix()), webhookOpts())
		if err != nil {
			t.Fatalf("%s: %v", v, err)
		}
		if ev.Status != StatusDeclined {
			t.Fatal("status")
		}
	}
}

func TestAnEventWithoutTheEventKeyIsStatusUpdated(t *testing.T) {
	body := `{"verification_id":"` + vid + `","status":"approved","reason":null,"timestamp":"2026-12-06T10:00:00+00:00"}`
	ev, err := ParseWebhookEvent([]byte(body))
	if err != nil {
		t.Fatal(err)
	}
	if ev.Event != EventStatusUpdated {
		t.Fatalf("Event = %q, a payload without event is a status.updated", ev.Event)
	}
	if string(ev.Raw) != body {
		t.Fatal("Raw must stay the body as received")
	}
	// Through the verifying entry point too, and the delivery ID stays empty without its header.
	h := webhookHeaders(body, webhookNow.Unix())
	h.Del("X-ProofAge-Webhook-Delivery-Id")
	ev, err = VerifyWebhook([]byte(body), h, webhookOpts())
	if err != nil || ev.Event != EventStatusUpdated || ev.DeliveryID != "" {
		t.Fatalf("%+v %v", ev, err)
	}
}

func TestAnExplicitNullOrEmptyEventIsStatusUpdated(t *testing.T) {
	for _, event := range []string{`null`, `""`} {
		body := `{"verification_id":"` + vid + `","event":` + event + `,"status":"declined"}`
		ev, err := ParseWebhookEvent([]byte(body))
		if err != nil || ev.Event != EventStatusUpdated {
			t.Errorf("event %s: %+v %v", event, ev, err)
		}
	}
	// A value the SDK does not know is kept as it is.
	ev, err := ParseWebhookEvent([]byte(`{"verification_id":"` + vid + `","event":"something.new","status":"approved"}`))
	if err != nil || ev.Event != "something.new" {
		t.Errorf("%+v %v", ev, err)
	}
}

func TestVerifyWebhookAcceptsAHandBuiltLowerCaseHeader(t *testing.T) {
	h := webhookHeaders(webhookBody, webhookNow.Unix())
	lower := http.Header{}
	for k, v := range h {
		lower[strings.ToLower(k)] = v // not canonical: what a struct literal or a map copy gives
	}
	ev, err := VerifyWebhook([]byte(webhookBody), lower, webhookOpts())
	if err != nil || ev.DeliveryID != "dlv_123" {
		t.Fatalf("%+v %v", ev, err)
	}
	// A header repeated in two spellings is still a repeat.
	lower["X-HMAC-Signature"] = h["X-Hmac-Signature"]
	if _, err := VerifyWebhook([]byte(webhookBody), lower, webhookOpts()); err == nil {
		t.Fatal("a signature header present twice was accepted")
	}
}
