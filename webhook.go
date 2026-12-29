package proofage

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/ProofAge/go-sdk/signature"
)

// WebhookError is the reason a webhook was refused: a Code, a Message and the HTTPStatus a
// receiver should answer. It is the type of the signature package, so errors.As works with
// either import.
type WebhookError = signature.WebhookError

// Webhook error codes.
const (
	WebhookCodeMissingSignature  = signature.CodeMissingSignature
	WebhookCodeMissingTimestamp  = signature.CodeMissingTimestamp
	WebhookCodeMissingAuthClient = signature.CodeMissingAuthClient
	WebhookCodeConfiguration     = signature.CodeConfiguration
	WebhookCodeInvalidAuthClient = signature.CodeInvalidAuthClient
	WebhookCodeTimestampTooOld   = signature.CodeTimestampTooOld
	WebhookCodeInvalidSignature  = signature.CodeInvalidSignature
	// WebhookCodeInvalidPayload: the signature is valid but the body is empty, not a JSON
	// object, or does not decode. HTTP status 400.
	WebhookCodeInvalidPayload = signature.CodeInvalidPayload
	// WebhookCodePayloadTooLarge: the body is larger than MaxBodyBytes. HTTP status 413.
	WebhookCodePayloadTooLarge = "PAYLOAD_TOO_LARGE"
)

// Webhook event kinds.
const (
	// EventStatusUpdated: the verification moved to Status.
	EventStatusUpdated = "status.updated"
	// EventDataUpdated: someone corrected document fields the reader got wrong; Status is
	// the current one, unchanged.
	EventDataUpdated = "data.updated"
)

const (
	headerSignature  = "X-HMAC-Signature"
	headerTimestamp  = "X-Timestamp"
	headerAuthClient = "X-Auth-Client"
	headerDeliveryID = "X-ProofAge-Webhook-Delivery-Id"

	defaultMaxBodyBytes = 1 << 20
)

// WebhookOptions configures the net/http webhook helpers.
type WebhookOptions struct {
	// APIKey and SecretKey default to PROOFAGE_API_KEY and PROOFAGE_SECRET_KEY.
	APIKey, SecretKey string
	// Tolerance is the largest accepted distance between the delivery's timestamp and the
	// clock. It defaults to PROOFAGE_WEBHOOK_TOLERANCE (seconds; anything that is not a
	// positive integer is ignored), then to 300 s. A value below one second (zero, negative,
	// or a bare 300, which is 300 nanoseconds) means the default: the time check can never
	// be switched off. For a wider window pass a large duration.
	Tolerance time.Duration
	// Now returns the current time; the default is time.Now.
	Now func() time.Time
	// MaxBodyBytes refuses a larger body before any hashing; default 1 MiB.
	MaxBodyBytes int64
}

// String shows the first 8 characters of the API key; the secret key is never shown.
func (o WebhookOptions) String() string {
	return describeWebhookOptions(o.APIKey, o.SecretKey, o.Tolerance, o.MaxBodyBytes)
}

// GoString is String.
func (o WebhookOptions) GoString() string { return o.String() }

// Format prints String for every verb, so no fmt verb prints the secret key.
func (o WebhookOptions) Format(f fmt.State, _ rune) { _, _ = f.Write([]byte(o.String())) }

// LogValue keeps the secret key out of structured logs (log/slog).
func (o WebhookOptions) LogValue() slog.Value { return slog.StringValue(o.String()) }

func describeWebhookOptions(apiKey, secretKey string, tolerance time.Duration, maxBody int64) string {
	secret := ""
	if secretKey != "" {
		secret = "***"
	}
	prefix := apiKey
	if len(prefix) > 8 {
		prefix = prefix[:8] + "..."
	}
	return "proofage.WebhookOptions{APIKey: " + prefix + ", SecretKey: " + secret + ", Tolerance: " + tolerance.String() +
		", MaxBodyBytes: " + strconv.FormatInt(maxBody, 10) + "}"
}

func (o WebhookOptions) resolve() WebhookOptions {
	if o.APIKey == "" {
		o.APIKey = os.Getenv("PROOFAGE_API_KEY")
	}
	if o.SecretKey == "" {
		o.SecretKey = os.Getenv("PROOFAGE_SECRET_KEY")
	}
	if o.Tolerance < time.Second {
		o.Tolerance = 0
		if n, err := strconv.Atoi(strings.TrimSpace(os.Getenv("PROOFAGE_WEBHOOK_TOLERANCE"))); err == nil && n > 0 {
			o.Tolerance = time.Duration(n) * time.Second
		}
	}
	if o.MaxBodyBytes <= 0 {
		o.MaxBodyBytes = defaultMaxBodyBytes
	}
	return o
}

func (o WebhookOptions) core() signature.WebhookOptions {
	return signature.WebhookOptions{APIKey: o.APIKey, SecretKey: o.SecretKey, Tolerance: o.Tolerance, Now: o.Now}
}

// WebhookEvent is the JSON body of a ProofAge webhook. Its timestamps are strings and its
// loosely specified blocks are typed `any` (a map, or a list when the server passes a PHP array through), so a format change on the sender's side never makes
// decoding fail: ProofAge retries a delivery the receiver refused.
type WebhookEvent struct {
	VerificationID string `json:"verification_id"`
	// Event is what happened: EventStatusUpdated or EventDataUpdated, or a string this version
	// does not know. It is never empty after parsing: a payload without it, such as a retry
	// of a delivery created before the field existed, is read as status.updated. Dispatch
	// on Event before Status: data.updated is a correction of document fields, not a decision.
	Event            string             `json:"event,omitempty"`
	Status           VerificationStatus `json:"status"`
	ExternalID       *string            `json:"external_id"`
	ExternalMetadata any                `json:"external_metadata"`
	// Reason is always present: a reason code only on resubmission_requested, declined and a
	// review caused by expected details, otherwise nil.
	Reason    *string `json:"reason"`
	Timestamp string  `json:"timestamp"`
	// Document is the object Verifications.Document returns, without media, on every
	// decision webhook. Left out when the workspace has webhook_include_document_data off,
	// and of a subscription's deliveries unless it has include_document_data. After an
	// erasure a resend keeps type and issuing_country and nulls every field.
	Document any `json:"document,omitempty"`
	// Reauth is only on a face re-verification.
	Reauth any `json:"reauth,omitempty"`
	// ExpectedDetails is only on a verification created with expected details: an object with
	// result and fields.<name>.result, expected and document, as ExpectedDetails describes.
	// A delivery without document data has no expected and document.
	ExpectedDetails any `json:"expected_details,omitempty"`
	// ChangedFields is only on data.updated: the names of the document fields the
	// correction changed (names only, no values).
	ChangedFields []string `json:"changed_fields,omitempty"`
	// DuplicateDetected, DuplicateCount and DuplicateOf are only set when a duplicate face
	// was found; DuplicateOf is the first duplicate.
	DuplicateDetected bool `json:"duplicate_detected,omitempty"`
	DuplicateCount    int  `json:"duplicate_count,omitempty"`
	DuplicateOf       any  `json:"duplicate_of,omitempty"`
	// FingerprintSignals are technical signals (ip_address, ip_country_code, ...), when any
	// were collected and the workspace or subscription includes document data.
	FingerprintSignals any `json:"fingerprint_signals,omitempty"`
	// ManualModeration says who approved or declined in the console.
	ManualModeration any `json:"manual_moderation,omitempty"`

	// DeliveryID is the X-ProofAge-Webhook-Delivery-Id header, not part of the body, and it is
	// not covered by the HMAC, so it is no defence against a replay. It stays the same across
	// ProofAge's automatic retries of one delivery (a manual resend gets a new one): de-duplicate
	// those retries on it. "" when the header is absent.
	DeliveryID string `json:"-"`
	// Raw is the body as received.
	Raw []byte `json:"-"`
}

// ReasonInfo returns what the API spec says about Reason (its outcome and scope). It
// returns false when there is no reason, or the code is one this version of the SDK does not
// know: handle that as a reason you cannot classify, not as an error.
func (e *WebhookEvent) ReasonInfo() (ReasonInfo, bool) {
	if e == nil || e.Reason == nil {
		return ReasonInfo{}, false
	}
	return LookupReason(*e.Reason)
}

// ParseWebhookEvent decodes a webhook body without checking its signature. Use it after
// signature.VerifyWebhook in a framework that gives you the raw bytes. An empty body, a
// body that is not a JSON object, or one that does not decode returns a *WebhookError with
// Code INVALID_PAYLOAD and HTTPStatus 400.
func ParseWebhookEvent(rawBody []byte) (*WebhookEvent, error) {
	trimmed := strings.TrimSpace(string(rawBody))
	if trimmed == "" || trimmed[0] != '{' {
		return nil, &WebhookError{Code: WebhookCodeInvalidPayload, Message: "the webhook body is not a JSON object", HTTPStatus: http.StatusBadRequest}
	}
	var e WebhookEvent
	if err := decodeJSON([]byte(trimmed), &e); err != nil {
		return nil, &WebhookError{Code: WebhookCodeInvalidPayload, Message: "the webhook body does not decode", HTTPStatus: http.StatusBadRequest}
	}
	if e.Event == "" {
		// A retry of a delivery created before the field existed has no event: the public
		// webhook schema says it is a status.updated.
		e.Event = EventStatusUpdated
	}
	e.Raw = append([]byte(nil), rawBody...)
	return &e, nil
}

// singleHeader returns the one value of a header, "" when absent, and false when it is
// repeated. The name is matched without regard to case, so a hand-built http.Header with
// lower-case keys (not made by Set, Add or the net/http server) works as well.
func singleHeader(h http.Header, name string) (string, bool) {
	values := headerValues(h, name)
	switch len(values) {
	case 0:
		return "", true
	case 1:
		return values[0], true
	}
	return "", false
}

// headerValues collects the values of every key of h that equals name in any letter case.
func headerValues(h http.Header, name string) []string {
	var values []string
	for key, v := range h {
		if strings.EqualFold(key, name) {
			values = append(values, v...)
		}
	}
	return values
}

// VerifyWebhook checks the signature of a delivery whose raw body you already hold and
// decodes it. h carries the X-HMAC-Signature, X-Timestamp and X-Auth-Client headers. A
// repeated header is refused as INVALID_SIGNATURE. It returns a *WebhookError on failure.
func VerifyWebhook(rawBody []byte, h http.Header, opts WebhookOptions) (*WebhookEvent, error) {
	opts = opts.resolve()
	if int64(len(rawBody)) > opts.MaxBodyBytes {
		return nil, &WebhookError{Code: WebhookCodePayloadTooLarge, Message: "the webhook body is too large", HTTPStatus: http.StatusRequestEntityTooLarge}
	}
	sig, ok1 := singleHeader(h, headerSignature)
	ts, ok2 := singleHeader(h, headerTimestamp)
	auth, ok3 := singleHeader(h, headerAuthClient)
	if !ok1 || !ok2 || !ok3 {
		return nil, &WebhookError{Code: WebhookCodeInvalidSignature, Message: "a signature header is repeated", HTTPStatus: http.StatusUnauthorized}
	}
	if err := signature.VerifyWebhook(rawBody, sig, ts, auth, opts.core()); err != nil {
		return nil, err
	}
	ev, err := ParseWebhookEvent(rawBody)
	if err != nil {
		return nil, err
	}
	if ids := headerValues(h, headerDeliveryID); len(ids) > 0 {
		ev.DeliveryID = ids[0]
	}
	return ev, nil
}

// VerifyWebhookRequest reads the request body (at most MaxBodyBytes, refused before any
// hashing otherwise), checks the signature and decodes the event. It does not check the
// method.
func VerifyWebhookRequest(r *http.Request, opts WebhookOptions) (*WebhookEvent, error) {
	opts = opts.resolve()
	var body []byte
	if r.Body != nil {
		var err error
		body, err = io.ReadAll(http.MaxBytesReader(nil, r.Body, opts.MaxBodyBytes))
		if err != nil {
			var tooLarge *http.MaxBytesError
			if errors.As(err, &tooLarge) {
				return nil, &WebhookError{Code: WebhookCodePayloadTooLarge, Message: "the webhook body is too large", HTTPStatus: http.StatusRequestEntityTooLarge}
			}
			return nil, &WebhookError{Code: WebhookCodeInvalidPayload, Message: "the webhook body could not be read", HTTPStatus: http.StatusBadRequest}
		}
	}
	return VerifyWebhook(body, r.Header, opts)
}

// WebhookHandler returns an http.Handler that verifies each delivery and calls fn with the
// event. It answers the error's HTTPStatus (401 for a failed check, 400 for INVALID_PAYLOAD,
// 413 for an oversized body, 500 for a misconfiguration), 500 when fn returns an error
// (ProofAge then retries the delivery), and 200 otherwise, always with an empty body. It
// does not check the method.
func WebhookHandler(fn func(ctx context.Context, e *WebhookEvent) error, opts WebhookOptions) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ev, err := VerifyWebhookRequest(r, opts)
		if err != nil {
			status := http.StatusUnauthorized
			var we *WebhookError
			if errors.As(err, &we) && we.HTTPStatus != 0 {
				status = we.HTTPStatus
			}
			w.WriteHeader(status)
			return
		}
		if err := fn(r.Context(), ev); err != nil {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		w.WriteHeader(http.StatusOK)
	})
}
