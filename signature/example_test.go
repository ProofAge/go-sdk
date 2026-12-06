package signature_test

import (
	"fmt"
	"time"

	"github.com/ProofAge/go-sdk/signature"
)

// Verify a webhook delivery in a framework that gives only bytes and header values.
func ExampleVerifyWebhook() {
	body := []byte(`{"verification_id":"v1","status":"approved"}`)
	now := time.Unix(1_800_000_000, 0)
	sig := signature.SignWebhook(body, "sk_live_secret", now.Unix())

	err := signature.VerifyWebhook(body, sig, "1800000000", "pk_live_key", signature.WebhookOptions{
		APIKey:    "pk_live_key",
		SecretKey: "sk_live_secret",
		Now:       func() time.Time { return now },
	})
	fmt.Println(err)

	err = signature.VerifyWebhook(body, "0000", "1800000000", "pk_live_key", signature.WebhookOptions{
		APIKey:    "pk_live_key",
		SecretKey: "sk_live_secret",
		Now:       func() time.Time { return now },
	})
	fmt.Println(err)
	// Output:
	// <nil>
	// proofage webhook: INVALID_SIGNATURE: HMAC signature is invalid
}

// Sign a request by hand, for a runtime without the client.
func ExampleCanonicalJSON() {
	canonical := signature.CanonicalJSON("GET", "/v1/verifications", signature.QueryString(map[string]string{
		"status": "approved,declined", "limit": "10",
	}), nil, "1795049078")
	fmt.Println(canonical)
	fmt.Println(len(signature.HMACHex("sk_live_secret", []byte(canonical))))
	// Output:
	// 1795049078.GET/v1/verifications?limit=10&status=approved%2Cdeclined
	// 64
}
