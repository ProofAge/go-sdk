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
	sig := signature.SignWebhook([]byte(`{"u":"https://x","n":"J` + "ü" + `rgen"}`), "sk", now.Unix())
	err := signature.VerifyWebhook(body, sig, "1800000000", "pk", signature.WebhookOptions{
		APIKey: "pk", SecretKey: "sk", Now: func() time.Time { return now },
	})
	canonical := signature.CanonicalJSON("get", "/v1/verifications", signature.QueryString(map[string]string{"limit": "1"}), nil, "1800000000")
	if err != nil || canonical != "1800000000.GET/v1/verifications?limit=1" {
		os.Exit(1)
	}
	println("ok")
}
