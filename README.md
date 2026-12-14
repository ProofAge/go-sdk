# ProofAge Go SDK — identity and age verification for Go

**Platform:** https://proofage.net | **Docs:** https://docs.proofage.net | **Go packages:** https://pkg.go.dev/github.com/ProofAge/go-sdk

A Go client for the [ProofAge](https://proofage.net) API with **HMAC request signing**, **webhook signature
verification**, retries that never duplicate work, and clock-skew and replay handling. It uses the standard
library only: `go.mod` has no `require` lines.

```bash
go get github.com/ProofAge/go-sdk
```

## Quick start

Set your keys (from the ProofAge console):

```bash
PROOFAGE_API_KEY=pk_live_...
PROOFAGE_SECRET_KEY=sk_live_...
```

```go
package main

import (
	"context"
	"fmt"
	"log"

	proofage "github.com/ProofAge/go-sdk"
)

func main() {
	client, err := proofage.NewClient(proofage.Config{}) // keys from the environment
	if err != nil {
		log.Fatal(err)
	}

	created, err := client.Verifications.Create(context.Background(), proofage.CreateVerificationParams{
		ExternalID: "order-42",
	})
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println(created.URL) // send the person to this hosted page
}
```

Or pass the keys explicitly: `proofage.NewClient(proofage.Config{APIKey: "pk_live_...", SecretKey: "sk_live_..."})`.

A `*proofage.Client` is safe for concurrent use by many goroutines. Create one and share it.

Services: `client.Workspace` (`Get`, `Consent`), `client.Verifications` (`Create`, `List`, `Get`,
`AcceptConsent`, `UploadMedia`, `Submit`, `Document`, `DownloadMedia`, `DownloadMediaTo`, `Estimation`,
`BlockFace`, `ErasePersonalData`, `SetTestOutcome`) and `client.WebhookSubscriptions` (`Create`, `List`,
`Delete`). Every method takes a `context.Context` first. The full response contract, with every field and
error code, is [`AGENTS.md`](AGENTS.md) and the bundled [`openapi.json`](openapi.json); both are in the
module zip, under `$GOMODCACHE/github.com/!proof!age/go-sdk@<version>/`.

In a test workspace `SetTestOutcome` decides a verification without a person. In a document check you can
choose what the document says; fields left empty stay made up:

```go
v, err := client.Verifications.SetTestOutcome(ctx, id, proofage.SetTestOutcomeParams{
	Status:   proofage.OutcomeApproved, // Document is not allowed with OutcomeReview
	Document: &proofage.TestDocument{FirstName: "Erika", DateOfBirth: "2010-01-02"},
})
```

## Supported Go versions

The module declares `go 1.24` and uses no standard-library API newer than that; CI runs on every version
below. A Go version stays supported by this SDK for 12 months after its upstream end of life (Go supports
its two newest major releases). The floor rises only in a minor release that the previous release's
CHANGELOG announced.

| Go | Released | Upstream end of life | Supported by this SDK until |
|---|---|---|---|
| 1.24 | 2025-02-11 | 2026-02-10 | 2027-02-10 |
| 1.25 | 2025-08-12 | 2026-08-19 | 2027-08-19 |
| 1.26 | 2026-02-10 | when 1.28 ships (about Feb 2027) | 12 months later |
| 1.27 | 2026-08-19 | when 1.29 ships (about Aug 2027) | 12 months later |

**Announced:** the first release after 2027-02-10 raises the minimum to Go 1.25.

It needs no cgo. The client cross-builds for Windows, macOS, Linux and `js/wasm` (usable where Go's `net/http`
goes through `fetch`: browsers, Deno, Bun; not under Node.js, see below); the [`signature`](signature) subpackage, which signs requests and verifies webhooks and
imports no `net/http`, also builds for `wasip1` and with TinyGo (checked with TinyGo 0.45.0 in CI).

## Configuration

Every empty `Config` field falls back to its environment variable, then to the default.

| Field | Environment | Default | Notes |
|---|---|---|---|
| `APIKey` | `PROOFAGE_API_KEY` | required | |
| `SecretKey` | `PROOFAGE_SECRET_KEY` | required | Signs requests. Never sent and never printed: `Config`, `Client` and both `WebhookOptions` types print `***` under every fmt verb (except `%p` on a struct value, which `go vet` rejects) and in `log/slog`, and no error contains it. A `Config` or `WebhookOptions` held in an *unexported* field of your own struct still prints the secret under `%v`/`%+v` and slog's text handler, because fmt cannot call methods on unexported fields: keep them in exported fields or print only the client |
| `BaseURL` | `PROOFAGE_BASE_URL` | `https://api.proofage.net` | The API origin. A trailing `/v1` is stripped, so the OpenAPI `servers` entry works. A path prefix (a proxy) is allowed; the signature covers `/v1/...` only |
| `Version` | `PROOFAGE_VERSION` | `v1` | |
| `Timeout` | `PROOFAGE_TIMEOUT` | `30s` | Per attempt. **The environment value is in seconds** |
| `RetryAttempts` | `PROOFAGE_RETRY_ATTEMPTS` | `3` | `1` means no retries |
| `RetryDelay` | `PROOFAGE_RETRY_DELAY` | `1s` | Linear backoff (delay × attempt). **The environment value is in milliseconds.** The field cannot express zero (0 means "unset"); `PROOFAGE_RETRY_DELAY=0` means no delay |
| `HTTPClient` | | see below | |
| `SDKTokens` | | none | `name/version` tokens of a package that wraps this SDK, sent in `X-ProofAge-Sdk` |
| `UserAgent` | | `ProofAge-Go/<version> (Go <ver>; <os>/<arch>)` | Printable ASCII |
| `Clock` | | `time.Now` | For tests |

> **Units clash with the Node SDK.** `PROOFAGE_TIMEOUT` is in **seconds** and `PROOFAGE_RETRY_DELAY` in
> **milliseconds** here, as in the Laravel, PHP and Python SDKs, so one `.env` works for all of them. The
> Node SDK reads both variables in milliseconds. `PROOFAGE_TIMEOUT=30` is 30 seconds in Go and 30 ms in Node.

`NewClient` returns a `*proofage.ConfigError` for a missing key (the message names the variable to set), an
invalid `BaseURL`, a bad `SDKTokens` entry or `UserAgent`, and an environment number that does not parse.

**HTTP client.** The default client clones `http.DefaultTransport` with a 10-second connect timeout (shorter
than the 30-second attempt timeout, so an unreachable host can be told from a lost answer and a POST is
retried), keeps your proxy settings from the environment, and **does not follow redirects**: Go would
forward `X-API-Key` and the signature to another host and turn a redirected POST into a GET. `/v1` never
redirects; a 3xx is reported as `ErrUnexpectedResponse`. If your program has replaced
`http.DefaultTransport` with a wrapper (OpenTelemetry, a tracing agent), the wrapper is used as is. Pass
`Config.HTTPClient` for your own proxy, TLS settings or test double; the SDK uses it as given and never
changes it or closes it. In that case keep its dialer's timeout below `Timeout`, and make it return
redirects instead of following them.

**js/wasm.** Under `GOOS=js` Go's `net/http` goes through `fetch` in browsers, Deno, Bun and other
fetch-based Wasm hosts. Under **Node.js** Go turns `fetch` off (go.dev/issue/57613), so a js/wasm client
has no real network there and every call fails with a dial error: use a native build on Node.js. Wherever
`fetch` is used it ignores `CheckRedirect` and follows redirects itself, so the "no redirects" guarantee above
does not hold there; `/v1` never redirects, so this only matters if `BaseURL` points at something that does.

**Containers.** In a `scratch` or distroless image there are no root certificates: copy
`/etc/ssl/certs/ca-certificates.crt` from a build stage (or use `gcr.io/distroless/static`, which has them),
or every HTTPS call fails with an unknown-authority error. You can also embed them with
`import _ "golang.org/x/crypto/x509roots/fallback"` in your own program, which adds a dependency to *your*
module, not to this one.

**FIPS.** HMAC-SHA256 and SHA-256 are approved algorithms, so everything works with Go's FIPS 140-3 mode
(`GODEBUG=fips140=on`, Go 1.24+). CI runs the whole test suite with `GODEBUG=fips140=only`. In that mode Go refuses HMAC keys shorter than 14 bytes; ProofAge secret keys are far longer, and `NewClient` returns a `ConfigError` for a shorter one.

## Retries, timeouts and clocks

The SDK retries only where a repeat cannot duplicate work on the server:

| Request | Retried on | Never retried on |
|---|---|---|
| `GET` | 408, 429, 5xx, attempt timeouts, transport errors | other 4xx |
| `Verifications.Create`, `WebhookSubscriptions.Create` (carry an `Idempotency-Key`) | as `GET`, plus `409 IDEMPOTENCY_KEY_IN_PROGRESS` honouring `Retry-After` | other 4xx |
| Any other `POST` / `DELETE` | 429; errors raised **before** the request was sent (DNS failure, connection refused, dial timeout) | 5xx, attempt timeouts, a dropped connection: the server may already have acted |
| `DownloadMedia` | nothing | every status |

- Every attempt gets a fresh `X-Timestamp` and a new signature; the same `Idempotency-Key` is sent on every
  attempt. The two create calls generate a UUID v4 key themselves; pass `proofage.WithIdempotencyKey("order-42")`
  to make a call you repeat yourself (after a crash, from a queue) create at most one resource.
- A `429` waits for `Retry-After` (seconds or an HTTP date) when it is at most 60 s, else for
  `RetryDelay × attempt`. `REAUTH_RATE_LIMITED` clears over 24 hours and is returned at once.
- If your server's clock is more than 5 minutes off, the API answers `401 TIMESTAMP_OUT_OF_RANGE`; the SDK
  learns the offset from the `Date` header, uses it from then on and resends once.
- A byte-identical request signed in the same second as another is refused as `REPLAYED_REQUEST`; the SDK
  signs it again in the next second and resends once. Neither resend counts against `RetryAttempts`.
- The caller's context bounds the whole call, retries and waits included; every wait ends when it does, and a
  cancelled call is never retried. `Timeout` bounds each attempt. For a download it bounds the wait for the
  response headers; after them only your context bounds the stream.

## Errors

```go
created, err := client.Verifications.Create(ctx, params)
if err != nil {
	var apiErr *proofage.APIError
	switch {
	case errors.Is(err, proofage.ErrValidation) && errors.As(err, &apiErr):
		fmt.Println(apiErr.Code, apiErr.Message, apiErr.ValidationErrors)
	case errors.Is(err, proofage.ErrRateLimited):
		// retried already; the budget is spent
	case errors.Is(err, context.DeadlineExceeded):
		// your context or an attempt timed out
	default:
		return err
	}
}
```

| Type or sentinel | When |
|---|---|
| `*APIError` | The API answered with an error status. `StatusCode`, `Code` (the API's machine-readable code, such as `FACE_NOT_FOUND` or `TEST_WORKSPACE_ONLY`), `Message`, `ErrorData`, `ValidationErrors`, `RetryAfter`, `Method`, `Path` and the raw `ResponseBody` |
| `ErrAuthentication`, `ErrPaymentRequired`, `ErrPermissionDenied`, `ErrNotFound`, `ErrConflict`, `ErrValidation`, `ErrRateLimited`, `ErrServer` | `errors.Is` targets for 401, 402, 403, 404, 409, 422, 429 and 5xx |
| `ErrUnexpectedResponse` | A 2xx that is not JSON or does not decode (`BaseURL` most likely points at a website), an empty 2xx where a struct is promised, or a redirect |
| `*TransportError` | No answer: DNS, connection, TLS, a timeout, a cancelled context. `Unwrap` gives the cause |
| `*ConfigError` | A bad setting or argument, caught before anything is sent |

## Uploading and downloading media

```go
err := client.Verifications.UploadMedia(ctx, id, proofage.UploadMediaParams{
	File:     imageBytes,        // or Reader: r (read once, fully, into memory: it is hashed for the signature)
	Filename: "passport-front.jpg",
	Type:     proofage.MediaDocument,
	Side:     proofage.SideFront,
	Document: proofage.DocumentPassport,
})

rc, err := client.Verifications.DownloadMedia(ctx, id, mediaID) // streams; the caller closes it
if err != nil { /* ... */ }
defer rc.Close()

err = client.Verifications.DownloadMediaTo(ctx, id, mediaID, "front.jpg") // temp file, renamed after a 2xx
```

## Webhooks

ProofAge signs every webhook delivery with `X-HMAC-Signature` (HMAC-SHA256 of `{timestamp}.{raw body}`).
Verify the **raw bytes** before parsing them. Keys come from `PROOFAGE_API_KEY` / `PROOFAGE_SECRET_KEY` and the
tolerance from `PROOFAGE_WEBHOOK_TOLERANCE` (seconds, default 300) unless you set them in
`proofage.WebhookOptions`. A zero, negative or sub-second `Tolerance` means 300 seconds and never turns the time
check off (`Tolerance: 300` would be 300 *nanoseconds* in Go, so it is treated as the default as well).

ProofAge retries a delivery your endpoint refused: de-duplicate on `DeliveryID` to handle those honest
retries. `X-ProofAge-Webhook-Delivery-Id` is **not covered by the HMAC**, and the signature alone has no replay
protection inside the tolerance window, so against a replayed capture also de-duplicate on the signature (or a
hash of timestamp and body) and apply status changes idempotently. Dispatch on `event.Event` first:
`data.updated` is a document correction, not a decision.

### net/http

```go
mux := http.NewServeMux()
mux.Handle("POST /webhooks/proofage", proofage.WebhookHandler(
	func(ctx context.Context, e *proofage.WebhookEvent) error {
		if e.Event == proofage.EventDataUpdated {
			return nil
		}
		return process(ctx, e.DeliveryID, e.VerificationID, e.Status) // an error answers 500 and ProofAge retries
	}, proofage.WebhookOptions{}))
```

`WebhookHandler` answers 401 (or the check's status) on a failed check, 400 for a signed body that is not a
webhook event, 413 for a body over `MaxBodyBytes` (default 1 MiB), 500 when your function returns an error and
200 otherwise, with an empty body. For control over the response use `proofage.VerifyWebhookRequest(r, opts)`,
which returns the event or a `*proofage.WebhookError` (`Code`, `Message`, `HTTPStatus`).

### chi

```go
r := chi.NewRouter()
r.Method(http.MethodPost, "/webhooks/proofage", proofage.WebhookHandler(handle, proofage.WebhookOptions{}))
```

### gin

```go
r := gin.Default()
r.POST("/webhooks/proofage", func(c *gin.Context) {
	event, err := proofage.VerifyWebhookRequest(c.Request, proofage.WebhookOptions{})
	if err != nil {
		var we *proofage.WebhookError
		if errors.As(err, &we) {
			c.Status(we.HTTPStatus)
		} else {
			c.Status(http.StatusBadRequest)
		}
		return
	}
	// ... process event, de-duplicate on event.DeliveryID
	c.Status(http.StatusOK)
})
```

Do not bind the body (`c.ShouldBindJSON`) before verifying: the signature covers the raw bytes.

### echo

```go
e := echo.New()
e.POST("/webhooks/proofage", echo.WrapHandler(proofage.WebhookHandler(handle, proofage.WebhookOptions{})))
```

### Fiber

Fiber is built on fasthttp, not `net/http`, so use the framework-agnostic function from the `signature`
package and then decode the event:

```go
import (
	"github.com/ProofAge/go-sdk/signature"
	proofage "github.com/ProofAge/go-sdk"
)

app.Post("/webhooks/proofage", func(c *fiber.Ctx) error {
	body := c.Body()
	err := signature.VerifyWebhook(body,
		c.Get("X-HMAC-Signature"), c.Get("X-Timestamp"), c.Get("X-Auth-Client"),
		signature.WebhookOptions{APIKey: os.Getenv("PROOFAGE_API_KEY"), SecretKey: os.Getenv("PROOFAGE_SECRET_KEY")})
	if err != nil {
		var we *signature.WebhookError
		if errors.As(err, &we) {
			return c.SendStatus(we.HTTPStatus)
		}
		return c.SendStatus(fiber.StatusUnauthorized)
	}
	event, err := proofage.ParseWebhookEvent(body)
	if err != nil {
		return c.SendStatus(fiber.StatusBadRequest)
	}
	event.DeliveryID = c.Get("X-ProofAge-Webhook-Delivery-Id")
	// ... process event
	return c.SendStatus(fiber.StatusOK)
})
```

The `signature` functions do not read the environment, and Fiber's `c.Get` returns only the first value of a
repeated header, so a repeated signature header is not refused on this path.

### Testing your receiver

```go
sig := signature.SignWebhook(body, secretKey, time.Now().Unix()) // signature package
req.Header.Set("X-HMAC-Signature", sig)
req.Header.Set("X-Timestamp", strconv.FormatInt(time.Now().Unix(), 10))
req.Header.Set("X-Auth-Client", apiKey)
```

## Anything the SDK does not model yet

`client.Do` sends any signed JSON request through the same transport, retries, errors and options:

```go
var out map[string]any
err := client.Do(ctx, "GET", "verifications", map[string]string{"limit": "1"}, nil, &out)
```

## Wrapping this SDK

A package built on this SDK identifies itself: `proofage.Config{SDKTokens: []string{"my-wrapper/1.2.0"}}` sends
`X-ProofAge-Sdk: my-wrapper/1.2.0 go/<version>`.

## For AI agents

[`AGENTS.md`](AGENTS.md) is the response contract: every endpoint, field, error code and retry rule, checked
against the bundled [`openapi.json`](openapi.json) by `contract_test.go`.

## Development

```bash
go vet ./... && go test -race ./...
GODEBUG=fips140=on go test ./signature/...          # FIPS 140-3 mode
CGO_ENABLED=0 GOOS=js GOARCH=wasm go build ./...    # and windows, darwin, linux/arm64
GOOS=wasip1 GOARCH=wasm go build ./signature/...
go run ./internal/cmd/syncspec                       # refresh openapi.json from docs.proofage.net
PROOFAGE_OPENAPI_SRC=../proofage-docs/openapi.json go run ./internal/cmd/syncspec   # from a local file
go test -tags live ./...                             # live check against a TEST workspace (needs a gitignored .env)
```

The tests run every request through an independent stand-in API (`internal/standin`) that rebuilds the
canonical string from the raw request line with its own code, and through the golden HMAC vectors in
`testdata/sdk-standard/fixtures/hmac-vectors.json`, which every ProofAge SDK and the API itself share.

### Release notes for maintainers

1. Make the API change with its contract: `go run ./internal/cmd/syncspec`, then update `contract_test.go`,
   `types.go` and `AGENTS.md` until `go test ./...` passes.
2. Set `Version` in `version.go` and put the release date on the newest `## [x.y.z]` heading of
   `CHANGELOG.md`. Take the next version from the registry, never from `git tag`.
3. `scripts/check-release.sh vX.Y.Z` refuses a tag that differs from `Version` or the CHANGELOG, or that
   proxy.golang.org already knows. A published Go module version can never be replaced.
4. Tag `vX.Y.Z` on the public repository and push the tag; proxy.golang.org picks it up. The SDK stays on
   `v0` until its surface is settled; `v2` and later would need a `/v2` module path.
5. Pushing and tagging are outward actions: ask the owner first.

## License

MIT. See [LICENSE](LICENSE).
