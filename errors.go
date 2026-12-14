package proofage

import (
	"encoding/json"
	"errors"
	"strconv"
	"strings"
	"time"

	"github.com/ProofAge/go-sdk/signature"
)

// ErrProofAge is the base every error of this SDK matches with errors.Is: an *APIError, a
// *TransportError, a *ConfigError and a *WebhookError, also when the caller wrapped it with
// fmt.Errorf("...: %w", err). It is the same value as signature.ErrProofAge, so the match
// works through either import. Catch it to catch everything the SDK raises, including a
// failure while a download stream is read (a *TransportError); use the kind sentinels
// below, or errors.As, to tell the kinds apart. The one exception is a local file error of
// DownloadMediaTo (creating the temporary file, writing it, renaming it): it is returned as
// the *os.PathError or other error the os package gave, because it is not a failure of the
// API or of the network, and it does not match ErrProofAge.
var ErrProofAge = signature.ErrProofAge

// Sentinel errors for errors.Is. An *APIError matches the one for its HTTP status.
var (
	// ErrBadRequest matches a 400, such as IDEMPOTENCY_KEY_INVALID.
	ErrBadRequest = errors.New("proofage: bad request (400)")
	// ErrAuthentication matches a 401: a missing or wrong key or signature, or a clock too far off.
	ErrAuthentication = errors.New("proofage: authentication failed (401)")
	// ErrPaymentRequired matches a 402, such as PAYMENT_METHOD_REQUIRED.
	ErrPaymentRequired = errors.New("proofage: payment required (402)")
	// ErrPermissionDenied matches a 403, such as TEST_WORKSPACE_ONLY.
	ErrPermissionDenied = errors.New("proofage: permission denied (403)")
	// ErrNotFound matches a 404.
	ErrNotFound = errors.New("proofage: not found (404)")
	// ErrConflict matches a 409, such as VERIFICATION_PROCESSING or ERASURE_IN_PROGRESS.
	ErrConflict = errors.New("proofage: conflict (409)")
	// ErrValidation matches a 422; APIError.ValidationErrors and Code say what was wrong.
	ErrValidation = errors.New("proofage: validation failed (422)")
	// ErrRateLimited matches a 429.
	ErrRateLimited = errors.New("proofage: rate limited (429)")
	// ErrServer matches any 5xx.
	ErrServer = errors.New("proofage: server error (5xx)")
	// ErrUnexpectedResponse matches an answer the SDK cannot use: a 2xx that is not JSON
	// or does not decode (BaseURL most likely points at a website, not the API), an empty
	// body where one was promised, or a redirect.
	ErrUnexpectedResponse = errors.New("proofage: unexpected response")
)

// APIError is an answer of the API with an error status, or an answer that cannot be used.
// Branch on Code (such as FACE_NOT_FOUND or TEST_WORKSPACE_ONLY) for the reason, or use
// errors.Is with the Err sentinels for the kind:
//
//	var apiErr *proofage.APIError
//	if errors.As(err, &apiErr) && apiErr.Code == "FACE_NOT_FOUND" { ... }
//	if errors.Is(err, proofage.ErrNotFound) { ... }
type APIError struct {
	// StatusCode is the HTTP status.
	StatusCode int
	// Code is the API's machine-readable code, when it sent one.
	Code string
	// Message is the API's message, or a short description built from the status and body.
	Message string
	// ErrorData is the normalised error detail whatever shape the API used: the "error"
	// object, or the body without its field errors. Nil when the body had none.
	ErrorData map[string]any
	// ValidationErrors maps a field to its messages on a 422.
	ValidationErrors map[string][]string
	// RetryAfter is the Retry-After wait of a 429 or 409, when sent.
	RetryAfter time.Duration
	// Method and Path say which request failed, e.g. "POST" and "/v1/verifications".
	Method, Path string
	// ResponseBody is the raw body, for logging. It never contains the secret key.
	ResponseBody string

	unexpected bool
}

// Error implements error.
func (e *APIError) Error() string {
	var b strings.Builder
	b.WriteString("proofage: ")
	if e.Method != "" {
		b.WriteString(e.Method + " " + e.Path + ": ")
	}
	b.WriteString("HTTP " + strconv.Itoa(e.StatusCode))
	if e.Code != "" {
		b.WriteString(" " + e.Code)
	}
	if e.Message != "" {
		b.WriteString(": " + e.Message)
	}
	return b.String()
}

// Is makes errors.Is(err, ErrNotFound) and the other sentinels work.
func (e *APIError) Is(target error) bool {
	switch target {
	case ErrProofAge:
		return true
	case ErrUnexpectedResponse:
		return e.unexpected
	case ErrBadRequest:
		return !e.unexpected && e.StatusCode == 400
	case ErrAuthentication:
		return !e.unexpected && e.StatusCode == 401
	case ErrPaymentRequired:
		return !e.unexpected && e.StatusCode == 402
	case ErrPermissionDenied:
		return !e.unexpected && e.StatusCode == 403
	case ErrNotFound:
		return !e.unexpected && e.StatusCode == 404
	case ErrConflict:
		return !e.unexpected && e.StatusCode == 409
	case ErrValidation:
		return !e.unexpected && e.StatusCode == 422
	case ErrRateLimited:
		return !e.unexpected && e.StatusCode == 429
	case ErrServer:
		return !e.unexpected && e.StatusCode >= 500 && e.StatusCode <= 599
	}
	return false
}

// TransportError is a failure to get an answer: a refused or timed-out connection, a
// cancelled context, a dropped connection. Unwrap gives the cause, so errors.Is(err,
// context.DeadlineExceeded) and errors.As(err, &netErr) work.
type TransportError struct {
	Method, Path string
	Err          error
}

// Error implements error.
func (e *TransportError) Error() string {
	return "proofage: " + e.Method + " " + e.Path + ": " + e.Err.Error()
}

// Unwrap returns the cause.
func (e *TransportError) Unwrap() error { return e.Err }

// Is reports that a TransportError is an ErrProofAge.
func (e *TransportError) Is(target error) bool { return target == ErrProofAge }

// ConfigError is an invalid setting, found by NewClient or by a call's own checks
// before anything is sent. It never contains a key.
type ConfigError struct {
	// Field names the Config field (or the argument) at fault.
	Field, Message string
}

// Error implements error.
func (e *ConfigError) Error() string {
	return "proofage: invalid " + e.Field + ": " + e.Message
}

// Is reports that a ConfigError is an ErrProofAge.
func (e *ConfigError) Is(target error) bool { return target == ErrProofAge }

// parsedError is what parseErrorBody pulls out of an error body.
type parsedError struct {
	message   string
	data      map[string]any
	fieldErrs map[string][]string
}

func (p parsedError) code() string {
	c, _ := p.data["code"].(string)
	return c
}

// parseErrorBody reads the four shapes the API sends: {"error": {...}}, flat
// {"code", "message", ...}, Laravel's {"message", "errors"} and {"message"}.
func parseErrorBody(body []byte) parsedError {
	var out parsedError
	var top map[string]json.RawMessage
	if err := json.Unmarshal(body, &top); err != nil || top == nil {
		return out
	}
	if raw, ok := top["errors"]; ok {
		var fe map[string][]string
		if json.Unmarshal(raw, &fe) == nil {
			out.fieldErrs = fe
		}
	}
	if raw, ok := top["error"]; ok {
		var inner map[string]any
		if json.Unmarshal(raw, &inner) == nil && inner != nil {
			out.data = inner
			out.message, _ = inner["message"].(string)
			return out
		}
	}
	flat := map[string]any{}
	if json.Unmarshal(body, &flat) == nil {
		delete(flat, "errors")
		if len(flat) > 0 {
			out.data = flat
		}
		out.message, _ = flat["message"].(string)
	}
	return out
}

// newAPIError builds the error for a non-2xx answer.
func newAPIError(method, path string, status int, body []byte, retryAfter time.Duration) *APIError {
	p := parseErrorBody(body)
	message := p.message
	if message == "" {
		snippet := string(body)
		if len(snippet) > 200 {
			snippet = strings.ToValidUTF8(snippet[:200], "") + "..."
		}
		message = "HTTP " + strconv.Itoa(status)
		if snippet != "" {
			message += ": " + snippet
		}
	}
	return &APIError{
		StatusCode:       status,
		Code:             p.code(),
		Message:          message,
		ErrorData:        p.data,
		ValidationErrors: p.fieldErrs,
		RetryAfter:       retryAfter,
		Method:           method,
		Path:             path,
		ResponseBody:     string(body),
		unexpected:       status < 400,
	}
}
