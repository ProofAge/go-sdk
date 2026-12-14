package proofage

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"testing"

	"github.com/ProofAge/go-sdk/signature"
)

func TestA400MatchesErrBadRequest(t *testing.T) {
	c, _, _ := testClient(t, respond(400, `{"error":{"code":"IDEMPOTENCY_KEY_INVALID","message":"bad key"}}`))
	_, err := c.Verifications.Get(context.Background(), "0192a3b4-c5d6-7e8f-9a0b-1c2d3e4f5a6b")
	var apiErr *APIError
	if !errors.Is(err, ErrBadRequest) || !errors.As(err, &apiErr) || apiErr.StatusCode != http.StatusBadRequest || apiErr.Code != "IDEMPOTENCY_KEY_INVALID" {
		t.Fatalf("%v", err)
	}
	for _, other := range []error{ErrAuthentication, ErrPaymentRequired, ErrPermissionDenied, ErrNotFound, ErrConflict, ErrValidation, ErrRateLimited, ErrServer, ErrUnexpectedResponse} {
		if errors.Is(err, other) {
			t.Errorf("a 400 also matches %v", other)
		}
	}
	// A 4xx the SDK has no kind for stays the base error alone.
	teapot := &APIError{StatusCode: 418}
	if errors.Is(teapot, ErrBadRequest) || !errors.Is(teapot, ErrProofAge) {
		t.Error("a 418 must be the base error with no narrower kind")
	}
	// An unusable answer is not a 400, even when its status is.
	odd := newAPIError("GET", "/v1/x", 400, nil, 0)
	odd.unexpected = true
	if errors.Is(odd, ErrBadRequest) {
		t.Error("an unexpected answer matches ErrBadRequest")
	}
}

func TestEverySDKErrorMatchesTheBaseThroughWrapping(t *testing.T) {
	unexpected := newAPIError("GET", "/v1/x", 200, []byte("<html>"), 0)
	unexpected.unexpected = true
	for name, err := range map[string]error{
		"api error":       &APIError{StatusCode: 404},
		"unexpected":      unexpected,
		"transport error": &TransportError{Method: "GET", Path: "/v1/x", Err: errors.New("boom")},
		"config error":    &ConfigError{Field: "APIKey", Message: "required"},
		"webhook error":   &signature.WebhookError{Code: signature.CodeInvalidSignature, Message: "no", HTTPStatus: 401},
		"webhook (alias)": &WebhookError{Code: WebhookCodeInvalidPayload, HTTPStatus: 400},
		"transport + ctx": &TransportError{Method: "GET", Path: "/v1/x", Err: context.Canceled},
	} {
		wrapped := fmt.Errorf("verify: %w", fmt.Errorf("again: %w", err))
		if !errors.Is(wrapped, ErrProofAge) || !errors.Is(wrapped, signature.ErrProofAge) {
			t.Errorf("%s: does not match the base through wrapping", name)
		}
		if !errors.Is(err, ErrProofAge) {
			t.Errorf("%s: does not match the base", name)
		}
	}
	if ErrProofAge != signature.ErrProofAge {
		t.Error("the root package and the signature package must share one base value")
	}
}

func TestAForeignErrorDoesNotMatchTheBase(t *testing.T) {
	for name, err := range map[string]error{"plain": errors.New("x"), "canceled": context.Canceled, "wrapped": fmt.Errorf("x: %w", context.DeadlineExceeded)} {
		if errors.Is(err, ErrProofAge) {
			t.Errorf("%s matches the base", name)
		}
	}
}
