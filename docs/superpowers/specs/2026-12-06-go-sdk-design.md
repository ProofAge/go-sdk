# ProofAge Go SDK — `github.com/ProofAge/go-sdk`

Date: 2026-12-06. Status: reviewed by Fable (findings folded in); awaiting the owner's approval.

## 0. Why

ProofAge has official SDKs for Node, PHP, Python and Laravel. Go is the next most common server language, but nobody calls the API from Go today: a check of the API callers on 2026-12-06 found no Go clients. So this SDK is for new integrations, and for AI agents. The tenant MCP tells agents to sign requests by hand when their language has no SDK, and hand-written HMAC signing is where integrations go wrong.

What success looks like: a Go developer or an agent runs `go get github.com/ProofAge/go-sdk`, makes a verification in five lines, verifies a webhook in one, and never has to think about the canonical request, timestamps, retries or replays.

**Goals**
- All 17 operations of the public API (`/v1`), signed exactly as `app/Support/Api/CanonicalRequest.php` does.
- The same behaviour as `@proofage/node` 0.20.1 (`../proofage-node-client`): signing, retries, idempotency, clock-skew correction, replay handling, webhook checks, identification headers. Where Go has a better idiom (contexts, `error` values, `io.Reader`), the surface is Go's and the behaviour stays Node's.
- Runs wherever Go runs: no cgo, cross-compiles, `js/wasm` for the client, and `wasip1` (and ideally TinyGo) for signing and webhook verification.
- A response contract an agent can read from the installed module (`AGENTS.md`, bundled `openapi.json`), kept honest by a drift test.

**Non-goals (v0.1)**
- No code generation from `openapi.json`.
- No helpers for specific web frameworks. A framework-agnostic `Verify` and a `net/http` handler cover net/http, chi, gin and echo; Fiber users call the framework-agnostic function.
- No MCP or agent tooling (the Python SDK's 0.2 extras). No CLI.
- No browser-only request fields (the ones the widget sends and the spec hides with `@ignoreParam`). The other SDKs keep them as deprecated for backward compatibility; a new SDK has none to keep.

**Anti-goals**
- Any third-party dependency in `go.mod`.
- A signature that differs from the bytes sent, in any environment.
- A webhook check that can be switched off by a zero, negative or unset option.
- The secret key appearing in any error, log line, `String()` or `%v` output.

---

## 1. Decisions

### 1.1 Approved by the owner (2026-12-06)

| # | Decision |
|---|---|
| D1 | Module `github.com/ProofAge/go-sdk`, package `proofage`. Named like `php-sdk` and `python-sdk`. Users import it as `"github.com/ProofAge/go-sdk"` and refer to it as `proofage` (goimports adds the alias). |
| D2 | Hand-written types plus a contract test against the bundled `openapi.json` and `AGENTS.md`, as in the Python SDK. |
| D3 | Minimum Go version follows the SDK support rule (§10.1): `go 1.24`, tested on 1.24, 1.25, 1.26 and 1.27. |
| D4 | Standard library only. `go.mod` has no `require` lines. |
| D5 | Request signing and webhook verification live in a subpackage `github.com/ProofAge/go-sdk/signature` that imports no `net/http`, so it builds for `wasip1` and TinyGo. |

### 1.2 Calls made in this spec (owner to check while reading)

| # | Call | Why |
|---|---|---|
| C1 | `PROOFAGE_TIMEOUT` is read in **seconds** and `PROOFAGE_RETRY_DELAY` in **milliseconds**, as in Laravel, PHP and Python. Node reads both in milliseconds. | A `.env` written for the Laravel or PHP SDK must work unchanged. The README names the clash with Node. |
| C2 | Errors are one `*APIError` type, matched with `errors.Is(err, proofage.ErrNotFound)` and similar sentinels. | Go idiom. Node has three classes, Python eight; this gives Python's precision with one type. |
| C3 | The webhook canonical-JSON fallback keeps number literals exactly as written; Node re-formats them through `JSON.stringify`. | Needs no float formatting, so it runs on TinyGo. It also accepts a body re-encoded by PHP (`1.0` stays `1.0`), which Node does not. Identical to Node on every payload the API sends. |
| C4 | A webhook `CONFIGURATION_ERROR` carries HTTP status 500, as in Python. Node uses 418. | 500 is what a server should answer when it is misconfigured. |
| C5 | `DownloadMediaTo` writes a temporary file and renames it after a 2xx, as in Python. Node writes to the path directly. | A failed download never leaves a partial file. |
| C6 | A public `Client.Do` sends any signed JSON request (Node's public `makeRequest`); signature in §3.4. | Lets an integrator or agent call a field or endpoint before the SDK models it, still signed correctly. |
| C7 | Request structs carry only the fields the spec publishes; the contract test enforces it. | Keeps the widget-only fields out (non-goals). |
| C8 | The default HTTP client does not follow redirects (`CheckRedirect` returns `http.ErrUseLastResponse`). | Go would forward `X-API-Key` and the signature to another host and turn a redirected POST into a GET. `/v1` never redirects, so a 3xx is reported as `ErrUnexpectedResponse`. |
| C9 | The default transport dials with a 10 s connect timeout, shorter than the 30 s attempt timeout. | Otherwise an unreachable host surfaces as a bare context deadline, which cannot be told from "sent and no answer", and a POST would never be retried where Node retries it (`UND_ERR_CONNECT_TIMEOUT`). An injected client keeps its own dialer; the README says so. |
| C10 | A signed webhook whose body is empty, not a JSON object, or does not decode into `WebhookEvent` is `INVALID_PAYLOAD` (400), as in Python. Node answers 401 for an empty verified body. `WebhookEvent` keeps its timestamps as strings and carries the raw body, so a format change cannot make decoding fail. | A 400 tells the operator the body, not the key, is the problem; lenient typing keeps ProofAge from retrying a delivery the SDK merely failed to parse. |
| C11 | A webhook `Tolerance` below one second is treated as unset (300 s). | `Tolerance: 300` is 300 ns in Go; it would fail closed and refuse every delivery. |
| C12 | `BaseURL` may carry a path prefix (a proxy), as in Node: the prefix is on the URL, the signature covers `/{version}/…` only. | The proxy strips the prefix before the API sees the request, so that is what the server signs. |

---

## 2. Repository layout

```
go.mod                      module github.com/ProofAge/go-sdk, go 1.24 (no require lines)
doc.go                      package documentation with the quick start
client.go                   Config, NewClient, Client, Do, RequestOption, WithIdempotencyKey
transport.go                attempt loop: signing per attempt, retries, skew, replay
errors.go                   APIError, TransportError, ConfigError, sentinels
identification.go           X-ProofAge-Sdk and User-Agent
version.go                  const Version = "0.1.0"
types.go                    request params and response structs, enums
workspace.go                WorkspaceService
verifications.go            VerificationsService
webhook_subscriptions.go    WebhookSubscriptionsService
webhook.go                  VerifyWebhook, VerifyWebhookRequest, WebhookHandler, WebhookEvent
signature/                  package signature: no net/http
  request.go                canonical request (JSON and multipart), query string, Sign
  webhook.go                VerifyWebhook core, SignWebhook, WebhookError and codes
  canonicaljson.go          hand-written re-encoder for the fallback (§7.3)
internal/standin/           an independent stand-in API for the end-to-end tests (§9.3)
internal/cmd/syncspec/      `go run ./internal/cmd/syncspec`: pulls openapi.json
testdata/hmac-vectors.json  verbatim copy of ../proofage-php-sdk/resources/hmac-vectors.json
openapi.json                bundled spec (from docs.proofage.net), at the module root
AGENTS.md                   response contract for agents (ships in the module zip)
README.md  CHANGELOG.md  LICENSE (MIT, as the other SDKs)
.github/workflows/ci.yml
scripts/check-release.sh    refuses a tag that does not match Version or is already published
docs/superpowers/           this spec and the plan
```

`openapi.json` and `AGENTS.md` sit at the module root, so they are in the module zip and an agent finds them under `$GOMODCACHE/github.com/!proof!age/go-sdk@vX.Y.Z/`. Nothing embeds `openapi.json` into users' binaries: only tests read it.

---

## 3. Client surface

### 3.1 Construction

```go
import proofage "github.com/ProofAge/go-sdk"

client, err := proofage.NewClient(proofage.Config{})  // keys from the environment
client, err := proofage.NewClient(proofage.Config{APIKey: "pk_...", SecretKey: "sk_..."})

created, err := client.Verifications.Create(ctx, proofage.CreateVerificationParams{
    ExternalID: "order-42",
})
fmt.Println(created.URL)
```

```go
type Config struct {
    APIKey        string
    SecretKey     string
    BaseURL       string        // default https://api.proofage.net
    Version       string        // default "v1"
    Timeout       time.Duration // per attempt; default 30s
    RetryAttempts int           // default 3; 1 means no retries
    RetryDelay    time.Duration // default 1s; linear backoff (delay × attempt)
    HTTPClient    *http.Client  // default: see below
    SDKTokens     []string      // wrapper tokens for X-ProofAge-Sdk (§3.3)
    UserAgent     string        // replaces the default User-Agent
    Clock         func() time.Time // default time.Now; for tests
}
```

Each empty field falls back to its environment variable, then to the default, as in the Node and Python constructors:

| Field | Environment | Unit in the environment |
|---|---|---|
| `APIKey` | `PROOFAGE_API_KEY` | |
| `SecretKey` | `PROOFAGE_SECRET_KEY` | |
| `BaseURL` | `PROOFAGE_BASE_URL` | |
| `Version` | `PROOFAGE_VERSION` | |
| `Timeout` | `PROOFAGE_TIMEOUT` | seconds (C1) |
| `RetryAttempts` | `PROOFAGE_RETRY_ATTEMPTS` | |
| `RetryDelay` | `PROOFAGE_RETRY_DELAY` | milliseconds (C1) |

- `NewClient` returns a `*ConfigError` when a key is missing (the message names the variable to set), when `BaseURL` is not an absolute http(s) URL or carries a query or fragment, when an `SDKTokens` entry or `UserAgent` is invalid (§3.3), or when an environment number does not parse. A trailing `/v1` on `BaseURL` (copied from the OpenAPI `servers` entry) is stripped, as Node's `normalizeBaseUrl` does.
- **Default HTTP client.** If `http.DefaultTransport` is still an `*http.Transport` (comma-ok assertion), its `Clone()` with `DialContext` replaced by a `net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}` (C9); if an application has replaced `http.DefaultTransport` with a wrapper (otelhttp, a tracing agent), that wrapper is used as is. Either way proxy settings from the environment keep working. `CheckRedirect` returns `http.ErrUseLastResponse` (C8). No `Timeout` on the `http.Client`; the per-attempt timeout is a context deadline (§5.3).
- **Injected HTTP client.** `HTTPClient` is used as given: proxies, `otelhttp`, custom TLS, test doubles. The SDK never changes it, closes it or sets its `Timeout`. On `js/wasm` the default client goes through `fetch`.
- **Concurrent use.** A `*Client` is safe for concurrent use by many goroutines. The only mutable state is the clock offset (§5.4), stored in an `atomic.Int64`.
- **The secret never leaks.** `Client` has a `String()` (and `GoString()`) that shows the base URL, the version and the API key's first 8 characters, and the secret as `***`. `Config` gets the same methods. Tests assert this for `%v`, `%+v`, `%#v`, every `ConfigError` and every `APIError`.

### 3.2 Services

The verification ID is an argument, every method takes a `context.Context` first, and every call returns an `error`. Methods whose endpoint answers with an empty body return only `error`.

| Method | Endpoint | Returns |
|---|---|---|
| `Workspace.Get(ctx)` | `GET /workspace` | `*WorkspaceInfo` |
| `Workspace.Consent(ctx)` | `GET /consent` | `*ConsentInfo` |
| `Verifications.Create(ctx, CreateVerificationParams, ...RequestOption)` | `POST /verifications` | `*CreatedVerification` |
| `Verifications.List(ctx, ListVerificationsParams)` | `GET /verifications` | `*VerificationList` |
| `Verifications.Get(ctx, id)` | `GET /verifications/{id}` | `*Verification` |
| `Verifications.AcceptConsent(ctx, id, AcceptConsentParams)` | `POST /verifications/{id}/consent` | `*AcceptConsentResult` |
| `Verifications.UploadMedia(ctx, id, UploadMediaParams)` | `POST /verifications/{id}/media` (multipart) | `error` |
| `Verifications.Submit(ctx, id)` | `POST /verifications/{id}/submit` | `error` |
| `Verifications.Document(ctx, id)` | `GET /verifications/{id}/document` | `*VerificationDocument` |
| `Verifications.DownloadMedia(ctx, id, mediaID)` | `GET /verifications/{id}/media/{media}` | `io.ReadCloser` (the caller closes it) |
| `Verifications.DownloadMediaTo(ctx, id, mediaID, path)` | same | `error` (C5) |
| `Verifications.Estimation(ctx, id)` | `GET /verifications/{id}/estimation` | `*AgeEstimation` |
| `Verifications.BlockFace(ctx, id, BlockFaceParams)` | `POST /verifications/{id}/blocked-face` | `error` |
| `Verifications.ErasePersonalData(ctx, id, ErasePersonalDataParams)` | `DELETE /verifications/{id}/personal-data` | `*Verification` |
| `Verifications.SetTestOutcome(ctx, id, SetTestOutcomeParams)` | `POST /verifications/{id}/test-outcome` | `*Verification` |
| `WebhookSubscriptions.Create(ctx, CreateWebhookSubscriptionParams, ...RequestOption)` | `POST /webhook-subscriptions` | `*WebhookSubscription` |
| `WebhookSubscriptions.List(ctx)` | `GET /webhook-subscriptions` | `*WebhookSubscriptionList` |
| `WebhookSubscriptions.Delete(ctx, id)` | `DELETE /webhook-subscriptions/{id}` | `error` |

- An empty ID returns an error before anything is sent (Node: "Verification ID is required"). IDs go into the path through `url.PathEscape`.
- `WithIdempotencyKey(key)` sets the `Idempotency-Key` of a create. Without it, a create sends a fresh UUID v4 from `crypto/rand`. A key that is not 1–255 printable ASCII characters (0x21–0x7E) is refused before sending, as in Node.
- `List` takes `Status []VerificationStatus` (joined with commas), `ExternalID`, `Limit` and `Cursor`; zero values are left out of the query.
- `UploadMedia` takes `File []byte` **or** `Reader io.Reader` (exactly one), `Filename` (default `upload.bin`, as Node), `ContentType` (default `http.DetectContentType` of the first 512 bytes), `Type`, `Side` and `Document`. A reader is read once into memory: the file must be hashed for the signature and may be sent more than once. The README says so.
- `DownloadMedia` streams: the body is returned unread, never decoded, never buffered. It is never retried on an HTTP status (Node's rule: a download usually runs from a queue whose own backoff owns the wait); only the clock-skew resend applies (§5.4). It sends `Accept: application/json, */*;q=0.8` so errors come back as JSON.
- Field docs (what `reason_code` means, which statuses can be erased, which errors each call raises) are copied from Node's `src/resources/*.ts` and `AGENTS.md` into Go doc comments.

### 3.3 Identification

The same contract as every ProofAge client (`../proofage-node-client/src/sdk-identification.ts`):

- **`X-ProofAge-Sdk`** on every attempt: wrapper tokens from `SDKTokens`, outermost first, then the SDK's own `go/<Version>` last. A wrapper token named `go` (any case) is dropped. Each token must match `^[\x21-\x2E\x30-\x7E]+/[\x21-\x2E\x30-\x7E]+$`; anything else is a `ConfigError` at construction.
- **`User-Agent`**: `ProofAge-Go/<Version> (Go <ver>; <GOOS>/<GOARCH>)`, e.g. `ProofAge-Go/0.1.0 (Go 1.27.4; linux/arm64)`. `<ver>` is `runtime.Version()` without its `go` prefix, reduced to `[A-Za-z0-9.+_-]` and 32 characters (a dev build reports `devel go1.28-abc...`). A caller's `UserAgent` must be printable ASCII (0x20–0x7E), else `ConfigError`.
- Neither header is signed. The app has to add `go` to its known SDK names (§11).

### 3.4 `Client.Do` (C6)

```go
func (c *Client) Do(ctx context.Context, method, endpoint string, query map[string]string, body any, out any, opts ...RequestOption) error
```

- `endpoint` is relative to `/{version}/` (`"verifications/…"`); the caller escapes path segments. `query` is normalised and signed (§5.1). `body` is encoded as in §5.1 (`nil` or an empty object sends no body); a `[]byte` or `json.RawMessage` is sent as given, after a check that it is valid JSON. `out`, when not nil, receives the decoded 2xx body.
- Same transport, retries, errors and options (`WithIdempotencyKey`) as the typed methods, which are built on it. JSON only: multipart and downloads stay internal.

---

## 4. Types

- Hand-written structs in `types.go`, with `json` tags matching the API's snake_case names. Field lists come from `../proofage-node-client/src/types.ts` and its `AGENTS.md`, checked against `openapi.json` by the contract test (§8).
- **Unknown fields are ignored** by `encoding/json`, so a new API field never breaks an older SDK.
- **Nullable fields are pointers** (`*string`, `*time.Time`, `*int`); fields the API always sends are values. Free-form objects (`external_metadata`, `metadata`, `device_info`) are `map[string]any`.
- **Timestamps** are `time.Time` (RFC 3339 with an offset, which needs no tzdata). Date-only fields (`date_of_birth`, `expiry_date`) stay `string` (`YYYY-MM-DD`). The builder confirms each against a real response during the live check (§9.5).
- **Enums are open**: `type VerificationStatus string` with constants for the documented values. A value the SDK does not know yet arrives as is. Same for `BlockFaceReasonCode`, `ErasureReasonCode`, `TestOutcome`, `MediaType`, `DocumentSide`, `DocumentType`. `reason` (decline and resubmission reasons) is a plain `string`: the server's catalogue grows.
- **Request params** are structs with `omitempty` tags. Optional booleans are `*bool` (`IncludeDocumentData`), so "false" and "not sent" stay distinct. `proofage.Bool(true)` and `proofage.String("…")` helpers exist for pointers.
- Nested shapes get their own types: `DuplicateCheck`, `Erasure`, `Reauth`, `DocumentFields`, `MediaItem`, `AgeThreshold`, `ManualModeration` and the rest that Node's `types.ts` names.

---

## 5. Transport

### 5.1 Signing (in `package signature`)

- **JSON and body-less:** `{X-Timestamp}.` + `METHOD` + `/{version}/{path}` + (`?` + query when there is one) + raw body. Hex HMAC-SHA256 with the secret key.
- **Body bytes.** The params struct is encoded once per call with `json.NewEncoder` and `SetEscapeHTML(false)`, the trailing newline trimmed. If the result is `{}`, no body is sent and the empty string is signed, as in Node (`serializeJsonBody`). The SDK signs and sends those same bytes, with `Content-Type: application/json` when there is a body. `Accept: application/json` on every normal request.
- **Query string.** Symfony's normalised form: keys sorted, keys and values encoded as PHP's `rawurlencode` (RFC 3986: only `A-Z a-z 0-9 - _ . ~` stay bare, space is `%20`), empty values dropped. The same string is put on the URL and signed (`withQuery` in Node).
- **Multipart:** `{X-Timestamp}.` + `METHOD` + path + `\n` + fields + `\n` + the file SHA-256s, hex, sorted, comma-joined. Fields are PHP's `http_build_query(ksort_recursive($fields), '', '&', PHP_QUERY_RFC3986)`. The canonical builder handles nested maps and several files, because the golden vectors exercise both, even though `UploadMedia` sends one file and flat string fields.
- **Field normalisation, before signing and before sending:** nil and empty optional values dropped; `bool` → `"1"`/`"0"`; numbers → decimal string; maps and slices → compact JSON. Only those strings ever go into the multipart writer.
- **Exact bytes on the wire.** The request URL is built so that Go sends exactly the signed path and query, after any `BaseURL` prefix (C12): `url.URL` with `Path` and `RawPath` set from the escaped path and `RawQuery` from the normalised query. The stand-in (§9.3) re-derives the canonical string from the raw request line, so any re-encoding by `net/http` fails a test.
- **Hash once.** The multipart body is built once per call into a `[]byte`, with a boundary drawn at random once per call (`mime/multipart`'s default) and reused on every attempt, and the file hashes are computed once. Each attempt only re-signs with a new timestamp and sends the same bytes through a fresh `bytes.Reader` (`req.GetBody` set, so `net/http` can rewind it).
- **Public API of the package:** `CanonicalJSON(method, path, normalizedQuery string, body []byte, timestamp string) string`, `CanonicalMultipart(method, path, normalizedQuery string, fields map[string]any, fileHashes []string, timestamp string) string`, `QueryString(map[string]string) string`, `HMACHex(secret string, message []byte) string`, `SHA256Hex([]byte) string`. The query passed in is already normalised (the output of `QueryString`), so the package never parses a URL and needs no `net/url`. The golden vector that starts from `q=a+b` is parsed by the test with `url.ParseQuery` and fed through `QueryString`. With an empty timestamp the legacy (un-prefixed) string is produced, as the vectors' `json` and `multipart` sections need.

### 5.2 Retries

The rules are Node's `sendWithRetry` (`../proofage-node-client/src/client.ts`), unchanged:

| Request | Retried on | Never retried on |
|---|---|---|
| `GET` | 408, 429, 5xx, attempt timeouts, transport errors | other 4xx |
| A request with an `Idempotency-Key` (the two creates) | as `GET`, plus `409 IDEMPOTENCY_KEY_IN_PROGRESS` honouring `Retry-After`; the same key on every attempt | other 4xx |
| Any other `POST` / `DELETE` | 429; transport errors raised **before** the request was sent | 5xx, timeouts, a dropped connection: the server may already have acted |
| Download | nothing (skew resend only) | every status |

- **"Never sent" in Go** means the error chain holds a `*net.DNSError`, or a `*net.OpError` with `Op == "dial"` (refused, unreachable, or the dialer's own 10 s timeout from C9). This matches Node's `ECONNREFUSED`, `ENOTFOUND`, `EAI_AGAIN` and `UND_ERR_CONNECT_TIMEOUT`. A bare `context.DeadlineExceeded` from the attempt timeout is **not** "never sent": with an injected client whose dialer outlives `Timeout`, a POST to an unreachable host is then not retried, which errs on the safe side.
- **429:** waits for `Retry-After` (delta-seconds or an HTTP date, parsed with `http.ParseTime`) when it is at most 60 s; a longer one returns at once. Without `Retry-After`, only `RATE_LIMIT` (or a body with no code) is retried: `REAUTH_RATE_LIMITED` clears over 24 hours and returns at once.
- **Backoff** without `Retry-After`: `RetryDelay × attempt`.
- **Every wait is cancellable**: `select` on `ctx.Done()` and a timer. A cancelled caller context ends the call with an error wrapping `ctx.Err()` and is never retried.
- **Go's own resend.** `net/http` resends a request on a dropped keep-alive connection when it carries an `Idempotency-Key` header, with the same signature. The server may then answer `REPLAYED_REQUEST`, which §5.4 already handles. A test covers it.

### 5.3 Timeouts and context

- Each attempt runs under `context.WithTimeout(ctx, Timeout)`. The caller's context bounds the whole call, retries and waits included.
- A per-attempt timeout is a transport error for the retry table (retried only where it is safe). The body of a JSON response is read inside the attempt's deadline.
- **Downloads** must not use `context.WithTimeout` plus `defer cancel()`: that would kill the stream the caller is about to read. The attempt runs under `context.WithCancel(ctx)` with a `time.AfterFunc(Timeout, cancel)` that is stopped once the response headers arrive, so `Timeout` bounds the wait for headers as in Node. The returned `io.ReadCloser` wraps the body and calls `cancel` on `Close`. After the headers, only the caller's context bounds the stream.

### 5.4 Timestamps, clock skew and replays

- **`X-Timestamp`** on every attempt: Unix seconds from `Clock()` plus the learned offset. Each attempt signs anew, so a retry never reuses a signature.
- **Clock skew.** On `401 TIMESTAMP_OUT_OF_RANGE` with a parseable `Date` header, the client stores `serverTime − localTime` (milliseconds) in an `atomic.Int64`, used for every later timestamp, and resends once. A second refusal is returned. The same applies to downloads. Only Unix seconds are used; nothing loads a time zone.
- **Replays.** A non-GET answered `401 REPLAYED_REQUEST` is re-signed in the next whole second and sent once more; that resend does not count against `RetryAttempts`. Every re-attempt of a non-GET waits until the clock is in a new second first (Node's `untilNewSecond`, with its 50 ms margin and its guard against a frozen test clock).

---

## 6. Errors

```go
type APIError struct {
    StatusCode       int
    Code             string              // the API's machine-readable code, when it sent one
    Message          string
    ErrorData        map[string]any      // normalised detail, as Node's errorData
    ValidationErrors map[string][]string // field errors of a 422
    RetryAfter       time.Duration       // from a 429 or 409, when sent
    Method, Path     string              // e.g. "POST", "/v1/verifications"
    ResponseBody     string              // raw body, for logging; never contains the secret
}
func (e *APIError) Error() string
func (e *APIError) Is(target error) bool

var (
    ErrAuthentication   // 401
    ErrPaymentRequired  // 402
    ErrPermissionDenied // 403
    ErrNotFound         // 404
    ErrConflict         // 409
    ErrValidation       // 422
    ErrRateLimited      // 429
    ErrServer           // 5xx
    ErrUnexpectedResponse // a 2xx that is not JSON or does not decode
)

type TransportError struct{ Method, Path string; Err error } // Unwrap() returns Err
type ConfigError struct{ Field, Message string }
```

- The body is parsed in the four shapes the API sends, as Node's `parseErrorBody`: `{"error": {...}}`, flat `{"code", "message", ...}`, Laravel's `{"message", "errors"}` and `{"message"}`.
- `errors.Is(err, proofage.ErrNotFound)` works through `APIError.Is`; `errors.As(err, &apiErr)` gives the details. A `Code` such as `FACE_NOT_FOUND` or `TEST_WORKSPACE_ONLY` is how callers branch on a reason.
- A non-empty 2xx that is not JSON returns `ErrUnexpectedResponse` whose message says `BaseURL` most likely points at a website rather than the API, as Node does. A 2xx with an empty body where a struct is promised is also `ErrUnexpectedResponse`.

---

## 7. Webhooks

### 7.1 Core: `signature.VerifyWebhook`

```go
func VerifyWebhook(rawBody []byte, sig, timestamp, authClient string, opts WebhookOptions) error
type WebhookOptions struct {
    APIKey, SecretKey string
    Tolerance         time.Duration    // below 1 s means the default, 300 s (C11)
    Now               func() time.Time // default time.Now
}
func SignWebhook(rawBody []byte, secret string, timestamp int64) string // for tests and mocks
```

The checks run in Node's order (`../proofage-node-client/src/webhook.ts`) and return a `*WebhookError{Code, Message, HTTPStatus}`:

1. empty signature → `MISSING_SIGNATURE`;
2. empty timestamp → `MISSING_TIMESTAMP`;
3. empty auth client → `MISSING_AUTH_CLIENT`;
4. empty API key or secret → `CONFIGURATION_ERROR` (500, C4), only after the presence checks;
5. auth client ≠ API key (constant-time compare) → `INVALID_AUTH_CLIENT`;
6. a timestamp that is not 1–12 ASCII digits (no sign, no spaces, as the server's own check in `VerifyHmacSignature.php`) → `MISSING_TIMESTAMP`; this bound also rules out an overflow in `now − ts`;
7. `|now − ts| > tolerance` → `TIMESTAMP_TOO_OLD`;
8. `hmac.Equal` against `HMAC(secret, timestampHeader + "." + rawBody)`, over the header string exactly as received, then against the canonical re-encoding (§7.3) when it differs from the raw body; else `INVALID_SIGNATURE`.

All are 401 except `CONFIGURATION_ERROR`. **A zero, negative, sub-second or unset tolerance never turns the time check off**: it means 300 s. There is no "no limit" value; a caller who wants a wide window passes a large duration. Bytes of any origin are accepted, and an empty body is signed as the empty string, matching the `empty payload` vector. The package imports only `crypto/hmac`, `crypto/sha256`, `crypto/subtle`, `encoding/hex`, `errors`, `strconv`, `strings`, `sort`, `time` and `unicode/utf8`.

### 7.2 `net/http` helpers in the root package

```go
func VerifyWebhook(rawBody []byte, h http.Header, opts WebhookOptions) (*WebhookEvent, error)
func VerifyWebhookRequest(r *http.Request, opts WebhookOptions) (*WebhookEvent, error)
func WebhookHandler(fn func(ctx context.Context, e *WebhookEvent) error, opts WebhookOptions) http.Handler
func ParseWebhookEvent(rawBody []byte) (*WebhookEvent, error)
```

- `opts` is the root package's `WebhookOptions`: the core options plus `MaxBodyBytes` (default 1 MiB). Empty keys fall back to `PROOFAGE_API_KEY` / `PROOFAGE_SECRET_KEY`, the tolerance to `PROOFAGE_WEBHOOK_TOLERANCE` (seconds; anything that does not parse as a positive integer means 300).
- **A repeated header is refused.** If `h.Values("X-HMAC-Signature")` has more than one value, the result is `INVALID_SIGNATURE` (Node's "non-string signature" case). Same for a repeated `X-Timestamp` or `X-Auth-Client`. Never a panic.
- `VerifyWebhookRequest` reads the body through `http.MaxBytesReader`; an oversized body is refused before any hashing.
- After a valid signature, the body is decoded into `WebhookEvent`. A signed body that is empty, not a JSON object, or does not decode returns `*WebhookError{Code: "INVALID_PAYLOAD", HTTPStatus: 400}` (C10).
- **De-duplication.** `WebhookEvent.DeliveryID` is filled from the `X-ProofAge-Webhook-Delivery-Id` header (not from the body), and `WebhookEvent.Raw` holds the body bytes. The signature has no replay protection inside the tolerance window, so the README and `AGENTS.md` tell receivers to drop a `DeliveryID` they have already processed, as Node's `AGENTS.md` does.
- `WebhookHandler` answers 401 (or the error's `HTTPStatus`) on a failed check, 400 on `INVALID_PAYLOAD`, 500 when `fn` returns an error, 200 otherwise, with an empty body. It does not check the method, as Node does not.
- The README shows net/http, chi, gin and echo with `VerifyWebhookRequest` or `WebhookHandler`, and Fiber with `signature.VerifyWebhook` plus `ParseWebhookEvent`.
- `WebhookEvent` follows `AGENTS.md` "Outbound webhook" in the Node SDK, including `event` and `changed_fields` (`data.updated` events) and the optional `document`, `fingerprint_signals`, `manual_moderation` and `reauth` blocks. Unlike the API response types (§4), its timestamps are `string`s and its loosely specified blocks are `map[string]any` (C10).

### 7.3 Canonical-JSON fallback

The fallback accepts a body that a proxy or framework re-encoded. Its target is Node's: `JSON.stringify(JSON.parse(body))`, which equals PHP's `JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE` (the `expected_canonical` vector) except that PHP still escapes U+2028 and U+2029. Matching Node there is deliberate; it only matters for a re-encoded body that carries those two characters. `encoding/json` cannot produce it (map keys get sorted; `<>&` and U+2028/U+2029 get escaped), and TinyGo's reflection makes `encoding/json` partial anyway. So `canonicaljson.go` is a small hand-written scanner:

- whitespace outside strings is removed;
- object key order and duplicate keys are kept as written;
- strings are decoded and re-encoded: `"` and `\` escaped, `\b \f \n \r \t` as such, other control characters below 0x20 as `\u00XX` (lower-case hex), everything else (`/`, non-ASCII, U+2028) written as raw UTF-8; a lone surrogate escape stays escaped as `\udXXX`, as `JSON.stringify` does;
- numbers, `true`, `false` and `null` are copied as written (C3);
- invalid JSON or invalid UTF-8 means "no canonical form", so only the raw-body check applies.

The `expected_canonical` vector pins it, plus unit tests for each rule.

### 7.4 FIPS

HMAC-SHA256 and SHA-256 are approved algorithms, so everything works with Go's FIPS 140-3 mode on (`GODEBUG=fips140=on`, Go 1.24+). CI runs the `signature` tests in that mode (§10), and the README states it.

---

## 8. Contract with the API

`contract_test.go` in the root package reads `openapi.json`, `AGENTS.md` and an operation table that maps each SDK method to its method, path, request params type, query parameters and response type. It asserts, as `../proofage-python-sdk/tests/test_api_contract.py` does:

1. every table entry exists in the spec, and every spec operation is covered by an entry (17);
2. the `json` tags of each request params type equal the spec's request properties (multipart: the `form` tags of `UploadMediaParams` plus `file`);
3. `List`'s query fields equal the spec's query parameters;
4. the response struct's top-level `json` tags equal the spec's properties for every operation the spec describes, with a tripwire on that set. Python's set (`test_api_contract.py`, around lines 228–241) has 12: accept consent, create, document, erase personal data, estimation, get, list, set test outcome, both subscription create and list, consent, workspace. The test fails when the spec starts or stops describing one;
5. the methods that return only `error` include exactly upload, submit and block-face among those whose 2xx the spec declares without JSON content (as Python's check). Subscription delete is excluded because the spec declares its `204` with `application/json`, and the download because it returns a reader;
6. `AGENTS.md` has a heading per endpoint;
7. the enum constants match the spec's enums (block-face reason codes, erasure reason codes, test outcomes; subscription statuses are a subset of verification statuses; every status except `documents_required`, which comes from the attempt and not the verification, is named in the `status` parameter's description, as Python excludes it);
8. `Idempotency-Key` is a header of exactly the two creates, and those two methods take `...RequestOption`.

The method surface is checked through `reflect` on the service types, so renaming a method without updating the table fails.

`go run ./internal/cmd/syncspec` downloads `https://docs.proofage.net/openapi.json`, or copies `PROOFAGE_OPENAPI_SRC` (a URL or a file, such as `../proofage-docs/openapi.json` before the docs are published), and writes `openapi.json`. That is the same contract as the other SDKs' `sync-spec`.

---

## 9. Testing

All tests are standard `go test`, with no third-party assertion library.

### 9.1 Golden vectors first
`testdata/hmac-vectors.json` is a verbatim copy of the PHP SDK's file, sections `json`, `multipart`, `timestamped` and `webhook`. The `signature` tests run every vector and are written before any client code. A test also fails if the copy's `version` differs from the one the test expects, so a vector update is noticed.

### 9.2 Unit tests
- Query building, multipart field normalisation, the URL bytes on the wire, empty `{}` body.
- Retry table, row by row: each status and each transport error kind, for `GET`, keyed `POST`, plain `POST` and `DELETE`, with counts of attempts. A fake `RoundTripper` returns `*net.OpError{Op: "dial"}`, `*net.DNSError`, a timeout and a dropped connection.
- `Retry-After` in seconds, as an HTTP date, above 60 s; `REAUTH_RATE_LIMITED`; `409 IDEMPOTENCY_KEY_IN_PROGRESS`; the same `Idempotency-Key` on every attempt, a fresh timestamp and signature on every attempt.
- Clock skew: offset learned from `Date`, used afterwards, resent once only; on downloads too.
- Replay: one resend in a new second, not counted; a second replay returns. The frozen-clock guard.
- Context: cancellation during a backoff wait and during an attempt; never retried.
- Errors: the four body shapes; `errors.Is` for each sentinel; `ErrUnexpectedResponse` for an HTML 200.
- Identification: header values, token validation, the dropped `go` token, User-Agent cleaning.
- Secret: never present in `%v`/`%+v`/`%#v` of `Client`, `Config` or any error.
- Webhooks: every check in §7.1 in order; repeated headers; zero, negative and unset tolerance (each still refuses a timestamp 301 s old); `MaxBodyBytes`; `INVALID_PAYLOAD`; the handler's status codes; each canonical-JSON rule.
- Concurrency: 50 goroutines share one client while the offset is learned, under `-race`.
- From the spec review: a 3xx is not followed (C8); a replaced `http.DefaultTransport` does not panic; a dial timeout is retried for a POST and an attempt deadline is not (C9); a download stream stays readable after `DownloadMedia` returns and its headers wait is bounded by `Timeout`; the multipart boundary is the same on every attempt of a call; a 13-digit, signed or spaced webhook timestamp is `MISSING_TIMESTAMP`; `Tolerance: 300` (nanoseconds) behaves as 300 s; `DeliveryID` comes from the header; a `BaseURL` prefix is on the wire and not in the signature.

Fake time comes from `Config.Clock` and an internal sleep hook, not `testing/synctest`, which is not stable on Go 1.24.

### 9.3 End-to-end against an independent stand-in
`internal/standin` ports `../proofage-node-client/runtimes/stand-in.mjs` to Go on `httptest.Server`. It does **not** import `signature`: it rebuilds the canonical string from the request as received, taking the path and query from `r.RequestURI` (never `r.URL.Path` or `EscapedPath()`, which re-encode and would hide a mismatch), with `mime/multipart` parsing and its own `rawurlencode`. A variant mounted under a path prefix strips it first, as a proxy would (C12). It also checks `X-API-Key`, the timestamp window and the signature with `crypto/hmac` directly, and requires a UUID `Idempotency-Key` on creates. It answers all 17 operations with fixture bodies taken from the Node SDK's tests and `AGENTS.md`, and stores an upload so a download returns the same bytes.

`e2e_test.go` calls every SDK method against it and asserts the stand-in accepted each one. A control test sends a request with a tampered body and expects 401, so a stand-in that accepts everything is caught. The stand-in can also inject a status sequence (500 then 200, `REPLAYED_REQUEST`, `TIMESTAMP_OUT_OF_RANGE` with a `Date` 10 minutes ahead), so the retry behaviour is exercised end to end with real signature checks.

### 9.4 Example tests
`example_test.go` holds `Example…` functions for the quick start, webhooks and errors; they compile in CI and render on pkg.go.dev.

### 9.5 Live check (before any release, with the owner)
Against the owner's TEST workspace "WordPress plugin test" (tenant IT Brains), with keys the owner provides out of band in a gitignored `.env`: `workspace.Get`, `Consent`, `Create` → `Get` → `List` with filters → `SetTestOutcome(approved)` → `Get`, `WebhookSubscriptions` create, list and delete, an upload of a test image, and one real webhook delivery verified by `VerifyWebhookRequest` (through a tunnel the owner agrees to, or by fetching the delivery with the MCP's `get-webhook-delivery-request` and verifying those exact bytes). It runs as `go test -tags live ./...` and is never part of CI. The result goes in the PR description.

---

## 10. Tooling, CI and release

`.github/workflows/ci.yml`, on push and pull request:

- **test** matrix on `ubuntu-latest`, Go 1.24.x, 1.25.x, 1.26.x, 1.27.x: `go vet ./...`, `go test -race ./...`.
- **checks** (one job, latest Go): `gofmt -l` is empty; `go mod tidy` leaves no diff; `go.mod` has no `require`; cross builds with `CGO_ENABLED=0` for `windows/amd64`, `darwin/arm64`, `linux/arm64`, `js/wasm` (`./...`) and `wasip1/wasm` (`./signature/...`); `GODEBUG=fips140=on go test ./signature/...`; `govulncheck ./...` via `go run golang.org/x/vuln/cmd/govulncheck@latest` (a tool, not a module dependency); `go test` once on `windows-latest` and once on `macos-latest`.
- **tinygo**: `tinygo build` of `./signature` for `wasip1`. If TinyGo cannot build it, the builder records why in the README and the job is dropped, not left red.

The repository is public, so Actions minutes are free.

### 10.1 Supported Go versions
The SDK rule (Node and Python READMEs): a version stays supported for 12 months after its upstream end of life; the floor rises only in a minor release announced one release ahead; the README keeps a dated table. Go supports its two newest majors, so a major reaches end of life when the second one after it is released.

| Go | Released | Upstream end of life | Supported by this SDK until |
|---|---|---|---|
| 1.24 | 2025-02-11 | 2026-02-10 | 2027-02-10 |
| 1.25 | 2025-08-12 | 2026-08-19 | 2027-08-19 |
| 1.26 | 2026-02-10 | when 1.28 ships (≈ Feb 2027) | 12 months later |
| 1.27 | 2026-08-19 | when 1.29 ships (≈ Aug 2027) | 12 months later |

So `go.mod` says `go 1.24` (no `toolchain` line), and the code uses no standard-library API newer than 1.24; the 1.24 CI leg enforces it. 0.1.0's CHANGELOG already announces that the release after 2027-02-10 raises the floor to 1.25.

### 10.2 Release
- A release is a tag `vX.Y.Z` on the public repo; proxy.golang.org picks it up. The SDK stays on `v0` until the API surface is settled; v2 and later would need a `/v2` module path.
- `version.go`'s `Version` must equal the tag and the newest `CHANGELOG.md` heading (a test checks the CHANGELOG). `scripts/check-release.sh vX.Y.Z` refuses a tag that differs from `Version` or that proxy.golang.org already knows.
- Creating the GitHub repo, pushing and tagging all need the owner's explicit OK.

---

## 11. Changes outside this repo (each needs the owner's approval)

1. `proofageapp/app/Support/Verification/CreationSdk.php`: add `go` to `KNOWN`, with its test.
2. `proofageapp/.ai/rules` (the api-changes rule source, compiled into `CLAUDE.md`): add `ProofAge/go-sdk` to the repository table, with its sync command (`go run ./internal/cmd/syncspec`) and drift-test files (`contract_test.go`, `types.go`, `AGENTS.md`).
3. `ProofAge/docs`: a Go SDK page beside the Node, PHP and Python pages, the SDK list pages, and a changelog entry.
4. The tenant MCP's instructions and integration guide, which list the SDK per language (they currently tell a Go agent to sign by hand), and `ProofAge/mcp` if it lists SDKs.

---

## 12. Left to the builder

- Exact struct fields of every response type, from Node's `types.ts`, `AGENTS.md` and the fixtures, confirmed in the live check.
- Doc-comment wording, ported from Node.
- Internal structure of `transport.go`, as long as §5 holds and the tests in §9 pass.
- Whether the TinyGo job can stay (§10).
