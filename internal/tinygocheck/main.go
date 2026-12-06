// Command tinygocheck exercises the signature package so that `tinygo build` has a main
// package to compile: signing, query normalisation and webhook verification with the
// canonical-JSON fallback. CI builds it with TinyGo for wasip1; it also runs under Go.
package main

import (
	"os"
	"time"

	"github.com/ProofAge/go-sdk/signature"
)

func main() {
	now := time.Unix(1_800_000_000, 0)
	body := []byte(`{"u":"https:\/\/x","n":"Jürgen"}`)
	sig := signature.SignWebhook([]byte(`{"u":"https://x","n":"J`+"ü"+`rgen"}`), "sk_tinygo_check_key", now.Unix())
	err := signature.VerifyWebhook(body, sig, "1800000000", "pk", signature.WebhookOptions{
		APIKey: "pk", SecretKey: "sk_tinygo_check_key", Now: func() time.Time { return now },
	})
	canonical := signature.CanonicalJSON("get", "/v1/verifications", signature.QueryString(map[string]string{"limit": "1"}), nil, "1800000000")
	// A hostile, unauthenticated body nested far deeper than any real payload must be
	// refused without exhausting TinyGo's small stack.
	deep := make([]byte, 0, 40000)
	for i := 0; i < 20000; i++ {
		deep = append(deep, '[')
	}
	for i := 0; i < 20000; i++ {
		deep = append(deep, ']')
	}
	if _, ok := signature.CanonicalizeJSON(deep); ok {
		os.Exit(2)
	}
	if signature.VerifyWebhook(deep, sig, "1800000000", "pk", signature.WebhookOptions{
		APIKey: "pk", SecretKey: "sk_tinygo_check_key", Now: func() time.Time { return now },
	}) == nil {
		os.Exit(3)
	}
	if err != nil || canonical != "1800000000.GET/v1/verifications?limit=1" {
		os.Exit(1)
	}
	println("ok")
}
