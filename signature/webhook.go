package signature

import (
	"crypto/hmac"
	"crypto/subtle"
	"errors"
	"fmt"
	"strconv"
	"time"
)

// Webhook error codes, in the order VerifyWebhook checks them.
const (
	CodeMissingSignature  = "MISSING_SIGNATURE"
	CodeMissingTimestamp  = "MISSING_TIMESTAMP"
	CodeMissingAuthClient = "MISSING_AUTH_CLIENT"
	CodeConfiguration     = "CONFIGURATION_ERROR"
	CodeInvalidAuthClient = "INVALID_AUTH_CLIENT"
	CodeTimestampTooOld   = "TIMESTAMP_TOO_OLD"
	CodeInvalidSignature  = "INVALID_SIGNATURE"
	// CodeInvalidPayload is not raised by this package: the root package returns it
	// when a correctly signed body is empty or does not decode.
	CodeInvalidPayload = "INVALID_PAYLOAD"
)

// DefaultTolerance is the largest accepted distance between a webhook's timestamp and the clock.
const DefaultTolerance = 300 * time.Second

// ErrProofAge is the base every error of the SDK matches with errors.Is. The root package
// re-exports this value as proofage.ErrProofAge, so a match works through either import.
var ErrProofAge = errors.New("proofage: error")

// WebhookError is the reason a webhook was refused.
type WebhookError struct {
	// Code is one of the Code constants.
	Code string
	// Message is a short English description. It never contains a key or a signature.
	Message string
	// HTTPStatus is the status a receiver should answer: 401, or 500 for CodeConfiguration
	// and 400 for CodeInvalidPayload.
	HTTPStatus int
}

// Error implements error.
func (e *WebhookError) Error() string {
	return "proofage webhook: " + e.Code + ": " + e.Message
}

// Is reports that a WebhookError is an ErrProofAge.
func (e *WebhookError) Is(target error) bool { return target == ErrProofAge }

func webhookErr(code, message string, status int) *WebhookError {
	return &WebhookError{Code: code, Message: message, HTTPStatus: status}
}

// WebhookOptions configures VerifyWebhook.
type WebhookOptions struct {
	// APIKey and SecretKey are the workspace's keys. Both are required.
	APIKey, SecretKey string
	// Tolerance is the largest accepted distance between the timestamp and the clock.
	// A value below one second (zero, negative, or an integer such as 300 that means
	// 300 nanoseconds) means DefaultTolerance: the time check can never be switched off.
	Tolerance time.Duration
	// Now returns the current time; the default is time.Now.
	Now func() time.Time
}

// String shows the first 8 characters of the API key; the secret key is never shown.
func (o WebhookOptions) String() string {
	secret := ""
	if o.SecretKey != "" {
		secret = "***"
	}
	prefix := o.APIKey
	if len(prefix) > 8 {
		prefix = prefix[:8] + "..."
	}
	return "signature.WebhookOptions{APIKey: " + prefix + ", SecretKey: " + secret + ", Tolerance: " + o.Tolerance.String() + "}"
}

// GoString is String.
func (o WebhookOptions) GoString() string { return o.String() }

// Format prints String for every verb, so no fmt verb prints the secret key.
func (o WebhookOptions) Format(f fmt.State, _ rune) { _, _ = f.Write([]byte(o.String())) }

// SignWebhook returns the signature ProofAge sends for a webhook body: the hex
// HMAC-SHA256 of "{timestamp}.{body}". It is meant for tests and mock senders. It panics in
// Go's FIPS 140-only mode (GODEBUG=fips140=only) when secret is shorter than 14 bytes.
func SignWebhook(rawBody []byte, secret string, timestamp int64) string {
	return HMACHex(secret, []byte(strconv.FormatInt(timestamp, 10)+"."+string(rawBody)))
}

// VerifyWebhook checks a webhook delivery. rawBody must be the bytes received, sig,
// timestamp and authClient the values of X-HMAC-Signature, X-Timestamp and
// X-Auth-Client. It returns nil, or a *WebhookError.
//
// The checks run in a fixed order: signature, timestamp and auth client present;
// keys configured; auth client equals the API key; timestamp is 1 to 12 digits and
// within the tolerance; then the signature over "{timestamp}.{body}", first for the
// raw body and then for its canonical JSON re-encoding (a body a proxy or framework
// re-encoded still verifies).
func VerifyWebhook(rawBody []byte, sig, timestamp, authClient string, opts WebhookOptions) error {
	if sig == "" {
		return webhookErr(CodeMissingSignature, "X-HMAC-Signature header is required", 401)
	}
	if timestamp == "" {
		return webhookErr(CodeMissingTimestamp, "X-Timestamp header is required", 401)
	}
	if authClient == "" {
		return webhookErr(CodeMissingAuthClient, "X-Auth-Client header is required", 401)
	}
	if opts.APIKey == "" || opts.SecretKey == "" {
		return webhookErr(CodeConfiguration, "webhook verification needs both the API key and the secret key", 500)
	}
	if !KeyUsable(opts.SecretKey) {
		return webhookErr(CodeConfiguration, "the secret key cannot be used (FIPS 140-only mode needs at least 14 bytes)", 500)
	}
	if subtle.ConstantTimeCompare([]byte(authClient), []byte(opts.APIKey)) != 1 {
		return webhookErr(CodeInvalidAuthClient, "X-Auth-Client header is invalid", 401)
	}
	ts, ok := parseTimestamp(timestamp)
	if !ok {
		return webhookErr(CodeMissingTimestamp, "X-Timestamp header is invalid", 401)
	}

	tolerance := opts.Tolerance
	if tolerance < time.Second {
		tolerance = DefaultTolerance
	}
	now := time.Now
	if opts.Now != nil {
		now = opts.Now
	}
	diff := now().Unix() - ts
	if diff < 0 {
		diff = -diff
	}
	if diff > int64(tolerance/time.Second) {
		return webhookErr(CodeTimestampTooOld, "timestamp is outside the allowed tolerance", 401)
	}

	if signatureMatches(sig, opts.SecretKey, timestamp, rawBody) {
		return nil
	}
	if canonical, ok := CanonicalizeJSON(rawBody); ok && canonical != string(rawBody) &&
		signatureMatches(sig, opts.SecretKey, timestamp, []byte(canonical)) {
		return nil
	}
	return webhookErr(CodeInvalidSignature, "HMAC signature is invalid", 401)
}

// parseTimestamp accepts 1 to 12 ASCII digits, as the server's own check does; the
// bound also rules out an overflow in now - ts.
func parseTimestamp(s string) (int64, bool) {
	if len(s) < 1 || len(s) > 12 {
		return 0, false
	}
	var v int64
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return 0, false
		}
		v = v*10 + int64(s[i]-'0')
	}
	return v, true
}

// signatureMatches compares in constant time against the HMAC over the header string
// exactly as received, then the body.
func signatureMatches(sig, secret, timestampHeader string, body []byte) bool {
	expected := HMACHex(secret, []byte(timestampHeader+"."+string(body)))
	return hmac.Equal([]byte(sig), []byte(expected))
}
