# ProofAge Go SDK — API contract for agents

Implements ProofAge SDK standard v2 (https://github.com/ProofAge/sdk-standard/tree/v2).

This module (`github.com/ProofAge/go-sdk`, package `proofage`) wraps the ProofAge v1 HTTP API with
the Go standard library only. Services hang off the client: `client.Workspace`,
`client.Verifications` and `client.WebhookSubscriptions`. Every method takes a `context.Context`
first and returns an `error`; a call that answers with an empty body returns only `error`.
Responses are plain structs from `types.go`, and they are lenient: `encoding/json` ignores a field
the SDK does not know yet, and a status the SDK does not know yet arrives as a plain
`VerificationStatus` value (compare with `==` against the `Status…` constants and always handle the
default case). A machine-readable spec ships next to this file as `openapi.json` (authoritative for
endpoints and request bodies; where it does not describe a response, the shapes below are
authoritative). `go doc github.com/ProofAge/go-sdk` has the same text as Go doc comments. The
module is under `$GOMODCACHE/github.com/!proof!age/go-sdk@vX.Y.Z/`.

Requests send `X-API-Key`, `X-Timestamp` and `X-HMAC-Signature`. JSON field names are **snake_case**
to match the API. A single object is never wrapped in `data`; the two list endpoints answer
`{ data: [...] }` (plus `next_cursor` on `GET /verifications`), and their structs keep that shape.
Nullable fields are pointers (`*string`, `*time.Time`, `*int`); fields the API always sends are
values. Timestamps are `time.Time`; date-only fields (`date_of_birth`, `issue_date`,
`expiry_date`) stay `string` (`YYYY-MM-DD`). Free-form objects you send are `map[string]any`. Free-form values the API passes through raw (`external_metadata` in responses, and `external_metadata`, `document`, `reauth`, `duplicate_of`, `fingerprint_signals`, `manual_moderation` in `WebhookEvent`) are typed `any`: normally a `map[string]any`, but a PHP empty array arrives as `[]any`, and a missing value as nil. Assert before use: `if m, ok := ev.ManualModeration.(map[string]any); ok { … }`.

```go
import proofage "github.com/ProofAge/go-sdk"

client, err := proofage.NewClient(proofage.Config{}) // keys from PROOFAGE_API_KEY / PROOFAGE_SECRET_KEY
created, err := client.Verifications.Create(ctx, proofage.CreateVerificationParams{ExternalID: "order-42"})
fmt.Println(created.URL)
```

## Configuration

Field → environment variable → default. The environment variables use the **Laravel/PHP/Python
SDKs' units**, so one `.env` serves them all; the struct fields are Go durations.

| Field | Environment | Default | Notes |
|---|---|---|---|
| `APIKey` | `PROOFAGE_API_KEY` | required | Workspace API key |
| `SecretKey` | `PROOFAGE_SECRET_KEY` | required | Signs requests; never sent, never printed (`%v`, `%+v`, `%#v`, errors) |
| `BaseURL` | `PROOFAGE_BASE_URL` | `https://api.proofage.net` | API origin; a trailing `/v1` is stripped; a path prefix (a proxy) is allowed and is not signed; a relative URL, a non-http(s) scheme, a query, a fragment or credentials return a `*ConfigError` |
| `Version` | `PROOFAGE_VERSION` | `v1` | |
| `Timeout` | `PROOFAGE_TIMEOUT` (**seconds**) | `30s` | Per attempt (a context deadline). Node reads this variable in milliseconds |
| `RetryAttempts` | `PROOFAGE_RETRY_ATTEMPTS` | `3` | `1` means no retries |
| `RetryDelay` | `PROOFAGE_RETRY_DELAY` (**milliseconds**) | `1s` | Linear backoff unit (delay × attempt); `PROOFAGE_RETRY_DELAY=1000` is one second. The field cannot express zero (0 means "unset"); `PROOFAGE_RETRY_DELAY=0` means no delay |
| `RetryAfterCap` | `PROOFAGE_RETRY_AFTER_CAP` (**seconds**) | `60s` | The longest `Retry-After` a call waits for; a longer one is returned at once as the rate-limit error with `RetryAfter` set. Also bounds a `409 IDEMPOTENCY_KEY_IN_PROGRESS` wait. `Retry-After: 0` is at most any cap and is retried at once. `Config{RetryAfterCap: 0}` means unset (env, then 60s); to never wait set `PROOFAGE_RETRY_AFTER_CAP=0` or pass a value below one second such as `time.Nanosecond` (`Retry-After` is in whole seconds); a negative value or an environment value that is not a whole number of seconds that fits a `Duration` is a `*ConfigError`. A wait that would run past the context's deadline is not started: the rate-limit error is returned at once. In code that serves a request, lower the cap or use `apiErr.RetryAfter` |
| `HTTPClient` | — | owned | Used as given; the SDK never closes it or sets its `Timeout`. Make it return redirects instead of following them |
| `SDKTokens` | — | none | `name/version` tokens for a package wrapping this SDK (see "SDK identification") |
| `UserAgent` | — | SDK default | Replaces the User-Agent; `X-ProofAge-Sdk` is still sent |
| `Clock` | — | `time.Now` | For tests |

`NewClient` returns a `*ConfigError` (message names the variable to set) for a missing key, an invalid
base URL, a bad `SDKTokens` entry or `UserAgent`, and an environment number that does not parse.
A `*Client` is safe for concurrent use. The default HTTP client dials with a 10 s connect timeout
and does **not follow redirects** (a 3xx is reported as `ErrUnexpectedResponse`).

## Errors

An answer with an error status is an `*APIError`; no answer is a `*TransportError`; a bad setting
or argument caught before sending is a `*ConfigError`. `*APIError` carries `StatusCode`, `Code`
(the API's machine-readable code, when sent), `Message`, `ErrorData` (`map[string]any`),
`ValidationErrors` (`map[string][]string`, a 422's field errors), `RetryAfter`, `Method`, `Path` and
the raw `ResponseBody`. Match the kind with `errors.Is`, read the details with `errors.As`:

```go
var apiErr *proofage.APIError
switch {
case errors.Is(err, proofage.ErrNotFound):          // 404
case errors.As(err, &apiErr) && apiErr.Code == "FACE_NOT_FOUND": // a 422 media rejection
case errors.Is(err, proofage.ErrRateLimited):       // 429, after the retries ran out
}
```

| Sentinel | Status | Notes |
|---|---|---|
| `ErrBadRequest` | 400 | such as `IDEMPOTENCY_KEY_INVALID` |
| `ErrAuthentication` | 401 | also `TIMESTAMP_OUT_OF_RANGE` (second time), `REPLAYED_REQUEST` (second time), `MISSING_SIGNATURE` |
| `ErrPaymentRequired` | 402 | code `PAYMENT_METHOD_REQUIRED`; `ErrorData` has `free_verifications_remaining`, `trial_ends_at`, `trial_active` |
| `ErrPermissionDenied` | 403 | `TEST_WORKSPACE_ONLY` from `SetTestOutcome` in a live workspace; `VERIFICATION_MISMATCH` from `ErasePersonalData` |
| `ErrNotFound` | 404 | also an unknown webhook subscription |
| `ErrConflict` | 409 | `VERIFICATION_PROCESSING`, `ERASURE_IN_PROGRESS`, `IDEMPOTENCY_KEY_REUSED`, `REAUTH_HOSTED_ONLY` |
| `ErrValidation` | 422 | `ValidationErrors`; media rejections carry `Code` (e.g. `FACE_NOT_FOUND`); also `INVALID_STATUS`, `WEBHOOK_SUBSCRIPTION_LIMIT`, `VERIFICATION_NOT_FINAL`, `VALIDATION_ERROR`, `MISSING_REQUIRED_MEDIA` |
| `ErrRateLimited` | 429 | `RetryAfter` set when sent; `RATE_LIMIT`, `REAUTH_RATE_LIMITED` |
| `ErrServer` | 5xx | `ERASURE_FAILED` (503) from `ErasePersonalData` |
| `ErrProofAge` | any | the base: true for every error of the SDK (`*APIError`, `*TransportError`, `*ConfigError`, `*WebhookError`), also wrapped with `%w` |
| `ErrUnexpectedResponse` | any | a 2xx that is not JSON or does not decode (`BaseURL` most likely points at a website), an empty 2xx where a struct is promised, or a redirect |

### The standard's error kinds

| Kind | When | Carries |
| --- | --- | --- |
| bad request | 400 | error code |
| authentication | 401 | error code |
| payment required | 402 | error code |
| permission | 403 | error code |
| not found | 404 | error code |
| conflict | 409 | error code |
| validation | 422 | field errors, and the error code when the body has one |
| rate limit | 429 | the wait from `Retry-After`, in seconds, or nothing when the API sent none; the error code when the body has one |
| server | 5xx | status, and the error code when the body has one |
| network / timeout | no HTTP response | the underlying error as its cause |
| webhook verification | rejected webhook | reason code |

Every kind, the webhook verification error included, descends from the SDK's one base error, so catching the base catches them all. A failure below HTTP is always wrapped in the network kind, with the original error kept as its cause.

The error code is the API's machine-readable `code`, for example `INVALID_SIGNATURE`. The API adds codes without an SDK release: branch on the ones you know and handle the rest by kind.

A 429 whose `Retry-After` is at most the cap (60 seconds by default, set in the client options) is waited out and retried by the SDK. Above the cap the rate-limit error is raised at once, carrying the wait. In code that serves a request, or in a job with a short timeout, lower the cap or catch the rate-limit error and use its wait.

In Go the base is `proofage.ErrProofAge` (the same value as `signature.ErrProofAge`): `errors.Is(err, proofage.ErrProofAge)` is true for an `*APIError`, a `*TransportError`, a `*ConfigError` and a `*WebhookError`, also when you wrapped it with `fmt.Errorf("…: %w", err)`. A failure while a `DownloadMedia` stream is read (a reset, a cancelled context, a timeout) is a `*TransportError` with the cause too. The one exception is a local file error of `DownloadMediaTo` (creating the temporary file, writing it, renaming it): it is returned as the `os` package gave it and does not match `ErrProofAge`. The kinds are the sentinels of the table above (`ErrBadRequest` for a 400); a status with no sentinel (for example 418 or 408) is an `*APIError` that matches `ErrProofAge` alone. The network kind is a `*TransportError`, whose `Unwrap()` is the cause, and the webhook verification kind is a `*WebhookError`. `RetryAfter` is zero when the API sent none.

The API uses four error body shapes; the client reads all of them:

- `{ error: { code, message } }` — most errors (401 auth, 429 `RATE_LIMIT`, submit 422, media download 404, test outcome 403 `TEST_WORKSPACE_ONLY` and 422 `INVALID_STATUS`, subscription 422 `WEBHOOK_SUBSCRIPTION_LIMIT`, and on an erasure 403 `VERIFICATION_MISMATCH`, 409 `VERIFICATION_PROCESSING` / `ERASURE_IN_PROGRESS`, 422 `VERIFICATION_NOT_FINAL` and 503 `ERASURE_FAILED`). `ErrorData` is the inner object.
- `{ code, message, ...extra }` — flat: `402 PAYMENT_METHOD_REQUIRED` and media-quality rejections on upload (`422`, e.g. `FACE_NOT_FOUND`; `500 VALIDATION_SERVICE_UNAVAILABLE`). `ErrorData` is the whole body.
- `{ message, errors }` — request validation (`422`). `Code` is empty; `ValidationErrors` has the fields.
- `{ message }` — `403` (verification not in your workspace) and `404`.

`*TransportError` wraps the cause (`Unwrap`): `errors.Is(err, context.DeadlineExceeded)` is true for an
attempt timeout and `errors.Is(err, context.Canceled)` after a cancelled context, which is never retried.

## Retries

| Request | Retried on | Never retried on |
|---|---|---|
| `GET` | 408, 429, 5xx, attempt timeouts, transport errors | other 4xx |
| A call with an `Idempotency-Key` (`Verifications.Create`, `WebhookSubscriptions.Create`) | as `GET`, plus `409 IDEMPOTENCY_KEY_IN_PROGRESS` honouring `Retry-After`; the same key on every attempt | other 4xx |
| Any other `POST` / `DELETE` | 429; transport errors raised **before** the request was sent (DNS failure, connection refused, dial timeout) | 5xx, attempt timeouts, a dropped connection: the server may already have acted |
| `DownloadMedia` | nothing (the clock-skew resend only) | every status |

Every attempt is stamped with a fresh `X-Timestamp` and signed anew. A non-GET answered `401
REPLAYED_REQUEST` (a byte-identical request was signed in the same second; the server refuses it before
anything runs) is resent **once** in the next whole second, outside `RetryAttempts`; a second one is
returned. Before any re-attempt of a non-GET the client waits until its clock is in a later second than the
previous attempt's. On `401 TIMESTAMP_OUT_OF_RANGE` with a parseable `Date` header the client stores the
offset (server `Date` minus local clock), uses it for every later timestamp and resends once, outside
`RetryAttempts`. A 429 waits for `Retry-After` (seconds or an HTTP date) when it is at most `RetryAfterCap` (60 s by default) — a longer
one is returned at once with `RetryAfter` set — else `RetryDelay × attempt`; a 429 without `Retry-After` is backed
off the same way on every method, whatever its code. The one exception is `REAUTH_RATE_LIMITED`, which clears over
24 hours: it is returned at once on any method, with `RetryAfter` zero. A personal-data erasure is retried only when
the request never left and after a 429, never after a 409 or a 5xx. Every wait ends when the context does.

## Auth / HMAC

- `X-API-Key`: workspace API key (plaintext; the server SHA256-hashes it).
- `X-Timestamp`: current Unix time in seconds, sent on every request. The signature then covers
  `{X-Timestamp}.{canonical string}`. The server accepts a timestamp within 300 seconds and a signed request
  other than GET once.
- `Idempotency-Key`: sent only by the two create calls, a UUID v4 per call kept across retries, or
  `proofage.WithIdempotencyKey(key)` (1 to 255 printable ASCII characters, 0x21–0x7E; anything else returns a
  `*ConfigError` before sending). Within 24 hours the same key and request return the first response (header
  `Idempotent-Replayed: true`). Errors: `400 IDEMPOTENCY_KEY_INVALID`, `409 IDEMPOTENCY_KEY_REUSED` (the same key
  with a different request), `409 IDEMPOTENCY_KEY_IN_PROGRESS` (the first call is still running; the SDK waits).
- `X-HMAC-Signature`: hex HMAC-SHA256 with the secret key over a canonical string:
  - JSON / no-file requests: `{ts}.` + `METHOD` + `/{version}/{path}` + `?query` + raw body (direct concatenation; the
    query part only when there is one, keys sorted and keys and values RFC 3986-encoded, so `approved,declined` is
    `approved%2Cdeclined` and a space `%20`). The client sends exactly the query and body bytes it signed; an empty
    payload (`{}`) sends no body and signs the empty string.
  - Multipart (file) requests: `{ts}.METHOD/{version}/{path}\n{fields}\n{comma-joined sorted sha256(file) hashes}`
    where `{fields}` is PHP `http_build_query(ksort($fields), '', '&', PHP_QUERY_RFC3986)`.
- The `signature` subpackage (`github.com/ProofAge/go-sdk/signature`) builds these strings and verifies webhooks
  without importing `net/http`, so it also builds for `wasip1` and TinyGo. Golden vectors: `testdata/sdk-standard/fixtures/hmac-vectors.json`
  in the source repository.
- `client.Do(ctx, method, endpoint, query, body, &out, opts...)` sends any signed JSON request, for a field or an
  endpoint the SDK does not model yet; `endpoint` is relative to `/{version}/`, and the caller escapes path segments.

## Endpoints

Request structs carry only the fields the public API documents.

### GET /workspace — `client.Workspace.Get(ctx)` → `*WorkspaceInfo`
Request: none.
Response: `{ id: string, name: string, flow_type: string, mode: string, age_mode: *string, age_threshold: *int, verification_type: string, redirect_url: *string, webhook_url: *string, webhook_include_document_data: bool, allow_expired_documents: bool, allow_duplicate_accounts: bool, privacy_mode: string, private_discard_media: *bool, private_skip_device_signals: *bool }`. `webhook_include_document_data: false` means webhooks to `webhook_url` leave out `document`, `fingerprint_signals` and `manual_moderation.performed_by`, and no `data.updated` is sent there. `privacy_mode` is `private` or `protected`. `private_discard_media: true` means photos, video and document data are deleted right after the decision; `private_skip_device_signals: true` means no device fingerprint, IP address or device data is collected; both are nil in Protected mode. Read-only: the settings are changed in the console or through the MCP server.

### GET /consent — `client.Workspace.Consent(ctx)` → `*ConsentInfo`
Request: none.
Response: `{ id: int, version: int, text_sha256: string, url: string }` (`version` is informational: accept consent with `id` and `text_sha256`)

### POST /verifications — `client.Verifications.Create(ctx, CreateVerificationParams, ...RequestOption)` → `*CreatedVerification`
Request (all optional): `callback_url: string(<=2048), external_id: string(<=255), external_metadata: map[string]any, metadata: map[string]any, reference_verification_id: string(uuid)`. `reference_verification_id` makes the session a **face re-verification** (see below).
Response (`201`): `{ id, external_id, external_metadata, redirect_url, status, reason, duplicate_check: DuplicateCheck, erasure: *Erasure, privacy_mode, private_discard_media: *bool, private_skip_device_signals: *bool, private_data_deleted_at: *time.Time, consent_accepted_at, created_at, updated_at, reauth: *Reauth, url }` — `url` is the hosted session the person opens. `reauth` is set on a face re-verification only.
Errors: `402` `ErrPaymentRequired`; `422` `ErrValidation`; `400` `IDEMPOTENCY_KEY_INVALID` and `409` `IDEMPOTENCY_KEY_REUSED` (see *Auth / HMAC*); and, only when `reference_verification_id` is sent, the refusals under *Face re-verification*.

### Face re-verification — `client.Verifications.Create(ctx, CreateVerificationParams{ReferenceVerificationID: ...})`
Confirms that the person is the one who passed an earlier ID verification. Create the session with `reference_verification_id`: the `id` of an **approved, document-based verification of the same workspace** (a KYC, or an age verification done with a document; not an age estimation by selfie, not another re-verification). The person opens `url` and takes a selfie with the workspace's liveness check; no document is asked for. The selfie is compared 1:1 with the face of the reference verification and decided automatically: `approved` when it is the same person, `declined` with reason `reference.face.mismatch` when it is not, `declined` with `reference.unavailable` when the reference was erased or reversed in the meantime. There is no manual review of a re-verification.
- Not billed, in live workspaces too. The request must be HMAC-signed (the client always signs). The person completes it in the hosted page only: `POST .../consent`, `.../media` and `.../submit` answer `409 REAUTH_HOSTED_ONLY` for such a session, so this SDK's headless capture methods do not apply.
- The result is in the webhook (`WebhookEvent.Reauth`) and in `Get` / `List` as `Reauth`: `{ reference_verification_id: *string, reference_verified_at: *time.Time }`. Nothing of the reference's document is returned. Webhook subscriptions never receive re-verifications; the workspace webhook URL does.
- In a **test** workspace nothing is analysed: the session goes to `review` on submit like any test session, and `SetTestOutcome` decides it.
- Refusals when `reference_verification_id` is sent: `401 MISSING_SIGNATURE` (`ErrAuthentication`), `404 REFERENCE_VERIFICATION_NOT_FOUND` (`ErrNotFound`), `422 REFERENCE_NOT_APPROVED`, `422 REFERENCE_NOT_SUPPORTED`, `422 REFERENCE_UNAVAILABLE` (all `ErrValidation` with `Code`), `429 REAUTH_RATE_LIMITED` (`ErrRateLimited`; more than 10 re-verifications of one reference in a rolling 24 hours). `REAUTH_RATE_LIMITED` is not cleared by waiting seconds, so the SDK returns it at once without retrying.
- `DuplicateCheck`: `{ checked: bool, duplicate_count: int, duplicates: [ { verification_id: string, external_id: *string, similarity_score: float64, verified_at: *time.Time } ] }` — always present.
- `Reauth`: see above. `Erasure`: `{ erased_at: time.Time, scope: "personal_data", reason: *string, requested_via: *string ("customer"|"proofage"|"retention") }` — nil until the verification's personal data is erased. `reason` is an erasure reason code or nil if unrecorded.
- Privacy (always present): `privacy_mode`, `private_discard_media` and `private_skip_device_signals` as on the workspace, with the values the verification was created with. `private_data_deleted_at` is when Private mode finished deleting the photos, video and document data, normally within a minute of the final status; nil until then, and always nil in Protected mode and when `private_discard_media` is false. The decision webhook is sent first, so a read from your webhook handler can still get nil: read again a minute later. This deletion does not set `erasure`, because it is not an erasure. If you erase the data first, `erasure` is set and the date stays nil.

### Expected details — `CreateVerificationParams{ExpectedDetails: &ExpectedDetailsInput{...}}`
**Identity (KYC) workspaces only.** The name and date of birth you expect, compared with the ID document: `FirstName` and `LastName`, or `FullName` (not both), and `DateOfBirth` (`YYYY-MM-DD`, past) alone or with either. Refusals are an `*APIError`: `401 MISSING_SIGNATURE` for an unsigned request (the client always signs); `422` with errors under `expected_details` for another workspace type, a face re-verification, an empty object, an unknown field or a half name.
The create response, `List`, `All` and `ErasePersonalData` do not return it. `Get` and `SetTestOutcome` carry `Verification.ExpectedDetails` (`*ExpectedDetails`, nil when none was sent): `Result` and `Fields["first_name"|"last_name"|"full_name"|"date_of_birth"]` with `Result`, `Expected`, `Document`; `WebhookEvent.ExpectedDetails` is the same object as `any`. `Result` is `match`, `partial` (approved: one of two surnames, or an initial), `mismatch` or `not_compared`, and nil until a document is compared; the overall one is the worst. `Expected` and `Document` are nil after erasure or the retention period, and absent from a webhook without document data.
A mismatch never overrides a failed check. When the other checks pass, a mismatch gives `review` (default), `declined` or `approved`, by the workspace setting; `not_compared` gives `review` or `approved`, never `declined`. The `reason` is `expected_details.name.mismatch`, `expected_details.date_of_birth.mismatch` or `expected_details.not_compared`. A live `review` waits for your team (console **Needs review**, or the MCP server) after the person has seen the final screen: act on the webhook.

### GET /verifications — `client.Verifications.List(ctx, ListVerificationsParams)` → `*VerificationList`
Request (query, all optional; zero values are left out): `Status []VerificationStatus` (sent comma-separated; `StatusDocumentsRequired` is not a filter, such a verification is stored as `started`), `ExternalID string(<=255)` (exact, case-sensitive), `Limit int(1..100, default 20)`, `Cursor string` (the previous page's `NextCursor`; send the same filters with it).
Response: `{ data: [Verification], next_cursor: *string }` — newest first, each item the shape `Get` returns; `next_cursor` is nil on the last page. Only the API key's workspace is listed.
Errors: `422` `ErrValidation` (unknown status, `limit` out of range).

```go
var cursor string
for {
	page, err := client.Verifications.List(ctx, proofage.ListVerificationsParams{
		Status: []proofage.VerificationStatus{proofage.StatusApproved, proofage.StatusDeclined}, Limit: 100, Cursor: cursor,
	})
	if err != nil {
		return err
	}
	for _, v := range page.Data {
		_ = v
	}
	if page.NextCursor == nil {
		break
	}
	cursor = *page.NextCursor
}
```

`client.Verifications.All(ctx, ListVerificationsParams)` returns an `iter.Seq2[*Verification, error]` over every page with the same filters: it follows `NextCursor` until it is nil, starts at `Cursor`, fetches a page only when the previous one is used up, and `Limit` is the page size, not a total. The sequence can be ranged over more than once: every walk starts again from `Cursor`. A failed page is yielded once as `(nil, err)` and ends the sequence, and so does a `next_cursor` the walk has already used (an `*APIError` matching `ErrUnexpectedResponse`, instead of looping); after a `break` no further request is made.

```go
for v, err := range client.Verifications.All(ctx, proofage.ListVerificationsParams{Limit: 100}) {
	if err != nil {
		return err
	}
	_ = v
}
```

### GET /verifications/{verification} — `client.Verifications.Get(ctx, id)` → `*Verification`
Request: none.
Response: same as create **without** `url`.

### POST /verifications/{verification}/consent — `client.Verifications.AcceptConsent(ctx, id, AcceptConsentParams)` → `*AcceptConsentResult`
Request: `consent_version_id: int, text_sha256: string(64 hex)`. Both come from `Workspace.Consent()` (`ID` and `TextSHA256`). Custom capture flows only.
Response: `{ consent_version_id: int, consent_accepted_at: time.Time }`

### POST /verifications/{verification}/media — `client.Verifications.UploadMedia(ctx, id, UploadMediaParams)` → `error`
Request (multipart): `File []byte` **or** `Reader io.Reader` (exactly one; a reader is read once, fully, into memory because the file is hashed for the signature; image, <=10 MB; documents >=200px per edge), `Type: MediaSelfie|MediaDocument`, `Side: SideFront|SideBack` and `Document: DocumentID|DocumentDriverLicense|DocumentPassport|DocumentResidencePermit` (both required when `Type` is `MediaDocument`), optional `Filename` (default `upload.bin`) and `ContentType` (default: detected from the first 512 bytes). Requires consent accepted first.
Response: `200` with an **empty body**.
Errors: `422` `ErrValidation` with `Code` when the image is rejected (e.g. `FACE_NOT_FOUND`) or `ValidationErrors` for invalid fields; `500` `ErrServer` `VALIDATION_SERVICE_UNAVAILABLE`.

### POST /verifications/{verification}/submit — `client.Verifications.Submit(ctx, id)` → `error`
Request: none.
Response: `200` with an **empty body**. Error: `422` `{ error: { code, message } }` (e.g. `MISSING_REQUIRED_MEDIA`).

### GET /verifications/{verification}/document — `client.Verifications.Document(ctx, id)` → `*VerificationDocument`
Request: none.
Response: `{ document: { type: *DocumentType, issuing_country: *string, issuing_subdivision: *string, fields: { first_name: *string, last_name: *string, date_of_birth: *string, document_number: *string, middle_name: *string, gender: *DocumentGender, nationality: *string, place_of_birth: *string, address: *string, issue_date: *string, expiry_date: *string } }, media: [ { id: string, type: string ("selfie"|"document_front"|"document_back"), url: *string } ], meta: { attempt_id: *string } }`. `url` is nil once the media has been purged or is past retention.

Document semantics. nil means the field was not read or is not printed on that document (a passport has no address, many cards print no place of birth, the German identity card prints no sex). `type` is an open enum (`passport`, `id`, `driver_license`, `residence_permit`, `other`): `other` is a readable document that is not an identity card, passport, driving licence or residence permit, such as a health insurance card, and `id` is the same value the upload endpoint takes. `issuing_subdivision` is the state or province of issuance as a bare code (`FL` with `US`) or nil: filled today for US driving licences and ID cards, and kept after erasure. `issuing_country` and `nationality` are ISO 3166-1 alpha-2 (`XK` for Kosovo) and can differ, for example on a residence permit. `gender` is `F`, `M` or `X` (`X` means the document states that the sex is unspecified). `date_of_birth`, `issue_date` and `expiry_date` are `YYYY-MM-DD`: a document that prints only the month or year of expiry reports the last day of that period, a partially printed birth or issue date is nil, and a permanent document has a nil `expiry_date`. `place_of_birth` is the printed text. `address` is the printed text as read (trimmed, nil when empty, not parsed, may contain line breaks). Age workspaces receive only `type`, `issuing_country` and `first_name`, `last_name`, `date_of_birth`, `document_number`; on them the other seven keys are absent and read as nil.

### GET /verifications/{verification}/media/{media} — `client.Verifications.DownloadMedia(ctx, id, mediaID)` / `DownloadMediaTo(ctx, id, mediaID, path)`
`DownloadMedia` returns an `io.ReadCloser` that streams the image bytes, never decoded or buffered; **the caller closes it**. `DownloadMediaTo` streams to disk and returns only an `error`, writing a temporary file in the same directory and renaming it only after a complete 2xx download, so a failure never leaves a partial file. A failure of the stream is a `*TransportError`; a local file error is returned as is (see "The standard's error kinds"). A `429 REAUTH_RATE_LIMITED` carries no `RetryAfter` here either. `mediaID` is `media[].id` from `Document`; check its `url` is not nil first. Requests send `Accept: application/json, */*;q=0.8` so errors come back as JSON. Error: `404` `ErrNotFound` with `Code == "MEDIA_NOT_FOUND"`. An HTTP status is never retried, 429 included, except `401 TIMESTAMP_OUT_OF_RANGE` with a `Date` header, which learns the clock offset and is resent once. `Timeout` bounds the wait for the response headers; after them only the context bounds the stream.

### GET /verifications/{verification}/estimation — `client.Verifications.Estimation(ctx, id)` → `*AgeEstimation`
Request: none.
Response: `{ verification_id: string, attempt_id: *string, age_threshold: { minimum: *float64, passed: *bool, confidence: *float64 }, gender: *{ value: *int (0=female, 1=male), confidence: *float64 } }`.

### POST /verifications/{verification}/blocked-face — `client.Verifications.BlockFace(ctx, id, BlockFaceParams)` → `error`
Request: `reason_code: BlockFaceReasonCode`, `reason: string(<=1000)`.
Response: `204 No Content`.

### DELETE /verifications/{verification}/personal-data — `client.Verifications.ErasePersonalData(ctx, id, ErasePersonalDataParams)` → `*Verification`
Irreversibly erases the verification's personal data: images, recordings, document fields, analysis results and device data. The status, reason, dates, audit trail and the fact of the erasure stay. No webhook is sent. Afterwards `Get` carries `erasure: { erased_at, scope: "personal_data", reason, requested_via: "customer" }`, `Document` returns nil fields and every media item with `url: nil`, and the media download answers 404.
Request: `reason_code: ErasureReasonCode` (required), `reason: string(<=1000)` (required when `reason_code` is `other`).
Response: the `Verification`, as `Get` returns it, with its `erasure` block. A repeat call on an erased verification answers `200` with it again and changes nothing.
Only `approved`, `declined`, `abandoned`, `expired` and live `review` verifications can be erased (an erased review can then only be declined). Errors: `422` `ErrValidation` with `Code == "VERIFICATION_NOT_FINAL"` for any other status, or `Code == "VALIDATION_ERROR"` and `ValidationErrors` for a missing or unknown `reason_code` or `other` without a `reason`; `403` `ErrPermissionDenied` with `Code == "VERIFICATION_MISMATCH"` for another workspace's verification; `409` `ErrConflict` with `Code == "VERIFICATION_PROCESSING"` (the decision was made a moment ago and the pipeline is finishing) or `"ERASURE_IN_PROGRESS"` (another erasure of it is running), with `Retry-After: 3`; `503` `ErrServer` with `Code == "ERASURE_FAILED"` and `Retry-After: 3` (deleting the stored files failed, the erasure was rolled back and nothing was erased; safe to call again). The SDK retries neither the 409 nor the 503: call again after about 3 seconds. Limited to 60 calls a minute per workspace (a 429 is retried).

### POST /verifications/{verification}/test-outcome — `client.Verifications.SetTestOutcome(ctx, id, SetTestOutcomeParams)` → `*Verification`
**Test workspaces only.** Finishes the verification with the given outcome without a person, so an integration's handling of each outcome can be tested end to end; the decision webhooks are sent as for a real outcome. A verification nobody opened is moved through `started` and `submitted` first. Works from `created`, `started`, `submitted`, `review` and `resubmission_requested`.
Request: `status: TestOutcome` (`approved`, `declined`, `review`, `resubmission_requested`), `reason: string(<=1000)` — a note kept with a `resubmission_requested` outcome in the verification's history, **not** the decision `reason` code. Optional `Document *TestDocument` (`document`).
In a document check, `approved`, `declined` and `resubmission_requested` fill the document with made-up values (last name `SAMPLE`, a document number starting `TEST`), which `Document` and the webhooks then carry; a plain `review` leaves it empty. `TestDocument` chooses values instead, and a field left empty stays made up: `type: DocumentType` (`passport`, `id`, `driver_license`, `residence_permit`, `other`), `issuing_country` (ISO 3166-1 alpha-2), `issuing_subdivision` (such as `FL`), `first_name`, `middle_name`, `last_name`, `date_of_birth` (`YYYY-MM-DD`), `gender: DocumentGender` (`F`, `M`, `X`), `nationality` (ISO 3166-1 alpha-2), `place_of_birth`, `address`, `document_number`, `issue_date`, `expiry_date` (`YYYY-MM-DD`). An age workspace takes only `type`, `issuing_country`, `issuing_subdivision`, `first_name`, `last_name`, `date_of_birth` and `document_number`; a KYC workspace takes all of them. `document` is refused for a check that reads no document, and with `review` unless the verification has expected details and the document would send it to review: that is how to rehearse a mismatch.
Response: the `Verification`, as `Get` returns it, with its new `status`.
Errors: `403` `ErrPermissionDenied` with `Code == "TEST_WORKSPACE_ONLY"` in a live workspace (or `{ message }` for a verification of another workspace); `422` `ErrValidation` with `Code == "INVALID_STATUS"` when the verification is already final, or `ValidationErrors` for an invalid field. Not retried on 5xx.

### POST /webhook-subscriptions — `client.WebhookSubscriptions.Create(ctx, CreateWebhookSubscriptionParams, ...RequestOption)` → `*WebhookSubscription`
Subscribes a URL to the decision webhooks, in addition to the workspace webhook URL set in the console. Built for REST hooks such as Zapier: subscribe when an automation is turned on, delete the subscription when it is turned off. Up to 50 per workspace.
Request: `url: string` (http or https, <=2048, a public address: private, local and cloud-metadata addresses are refused), `statuses: []VerificationStatus` (any of `approved`, `declined`, `resubmission_requested`, `review`, `abandoned`, `expired`; empty for all of them), `include_document_data: *bool` (API default false; use `proofage.Bool(true)`).
Response (`201`): `{ id: string, url: string, statuses: []VerificationStatus (nil when every decision status is delivered), include_document_data: bool, created_at: time.Time }`.
Errors: `422` `ErrValidation` with `Code == "WEBHOOK_SUBSCRIPTION_LIMIT"` at 50 subscriptions, or `ValidationErrors` for an invalid field. Sends an `Idempotency-Key` like `Verifications.Create`; retried on 5xx with the same key.

Deliveries have the workspace webhook's body and headers (see "Outbound webhook"), only `event == "status.updated"` (never `data.updated`) and only for the subscribed statuses. They are signed with the secret key that signed the create request while that key exists, then with the active secret key. Unless `include_document_data` is true, the body leaves out `document`, `fingerprint_signals` and `manual_moderation.performed_by`. A delivery answered `410 Gone` deletes the subscription.

### GET /webhook-subscriptions — `client.WebhookSubscriptions.List(ctx)` → `*WebhookSubscriptionList`
Request: none.
Response: `{ data: [WebhookSubscription] }`, newest first. Not paginated (at most 50).

### DELETE /webhook-subscriptions/{subscription} — `client.WebhookSubscriptions.Delete(ctx, id)` → `error`
Request: none.
Response: `204 No Content`. Deliveries already queued are not sent.
Errors: `404` `ErrNotFound` for an id not in the workspace. Retried only on 429 and on a connection that was never made, never on 5xx.

An empty id returns a `*ConfigError` before anything is sent. IDs go into the path through `url.PathEscape`.

## Enums

All enums are open (`type … string`): an unknown value arrives as is.

- `status` (`VerificationStatus`): `StatusCreated`, `StatusStarted`, `StatusSubmitted`, `StatusResubmissionRequested`, `StatusApproved`, `StatusDeclined`, `StatusAbandoned`, `StatusExpired`, `StatusReview`, or `StatusDocumentsRequired` (the last is surfaced from the latest attempt's state, not a verification status). They are generated from `x-proofage.statuses` of the bundled spec into `facts_gen.go`, which is never edited by hand (`go generate .` after a spec sync). `IsFinal()`, `IsApproved()` and `NeedsResubmission()` are false for a status the SDK does not know. `FilterableStatuses()` and `SubscribableStatuses()` return the typed lists of what the list filter and a webhook subscription take, in spec order, as a new slice each call; the SDK never validates a filter against them, so a status the API adds later works without an SDK release.
- `status` of `SetTestOutcome` (`TestOutcome`): `OutcomeApproved`, `OutcomeDeclined`, `OutcomeReview`, `OutcomeResubmissionRequested`.
- `reason_code` of `ErasePersonalData` (`ErasureReasonCode`): `data_subject_request` (the verified person asked for their data to be erased), `customer_request` (you are erasing it on your own initiative), `retention_policy` (your retention window elapsed), `test_data` (a test or synthetic session), `other` (explain in `reason`, which is then required).
- `reason_code` of `BlockFace` (`BlockFaceReasonCode`): `presentation_attack` (spoof: screen, print or mask), `fraudulent_document` (forged, edited, or not a real document), `scam_or_abuse` (identity may be genuine — blocked for behaviour on your platform), `underage`, `other` (explain in `reason`). Optional over the API, mandatory in the ProofAge consoles: send it whenever a person made the decision, or the block cannot be told apart from an automated one in reporting.
- `reason` (on `declined` / `resubmission_requested` and a `review` caused by expected details; nil otherwise, a `resubmission_requested` without a reason included): a dotted code. `Reason`, `ReasonOutcome` (`ReasonOutcomeDeclined`, `ReasonOutcomeResubmission`, `ReasonOutcomeReview`) and `ReasonScope` (`ReasonScope…`, for example `ReasonScopeDocumentFront`) are generated from `x-proofage.reasons`, with a `Reason…` constant per published code (for example `ReasonDocumentFaceMismatch`). `LookupReason(code)` returns a `ReasonInfo{Code, Outcome, Scope}` and `false` for a code this SDK version does not know (a retired one, or one added later); `Verification.ReasonInfo()` and `WebhookEvent.ReasonInfo()` do the same for the `Reason` field, and also return `false` for a nil receiver or a nil `Reason`. The `Reason` fields stay `*string` and are never changed: treat a reason you cannot look up as an open string, not as an error.

## Outbound webhook (ProofAge → your `callback_url` / workspace webhook URL / webhook subscription)

Headers: `X-Auth-Client` (api key), `X-Timestamp` (unix seconds), `X-HMAC-Signature`
(= hex HMAC-SHA256 of `{timestamp}.{rawJsonBody}` with the active secret key, or for a webhook
subscription the secret key that created it while that key exists),
`X-ProofAge-Webhook-Delivery-Id`.

The signature proves the request came from ProofAge and was not altered. The timestamp window (5 minutes by default) means a captured request cannot be sent again after it. Never skip the check.

Inside the window a captured request still verifies. Two things close that gap: apply status changes idempotently (a status you already hold changes nothing), and, if you want the gap closed completely, remember the signatures you accepted for the length of the window and refuse a repeat.

ProofAge retries a delivery your endpoint did not accept, and signs every retry again with a new timestamp, so a retry carries a different signature. The delivery ID stays the same across automatic retries (a manual resend gets a new one): de-duplicate ProofAge's retries on it. It is not covered by the signature, so it is no defence against a replay.

`proofagetest.SignedWebhook(payload, proofagetest.Options{APIKey, SecretKey, Timestamp, DeliveryID})` builds a signed request for testing your handler without ProofAge: it returns `Body` (the exact bytes it signed) and a `Header` with `X-HMAC-Signature`, `X-Timestamp`, `X-Auth-Client` and `X-ProofAge-Webhook-Delivery-Id`. A `[]byte` or `json.RawMessage` payload is taken as already-encoded JSON and signed as given. `VerifyWebhook` matches header names without regard to case, so a hand-built lower-case `http.Header` works.

```go
func hook(w http.ResponseWriter, r *http.Request) {
	event, err := proofage.VerifyWebhookRequest(r, proofage.WebhookOptions{}) // keys and tolerance fall back to the environment
	if err != nil {
		var we *proofage.WebhookError
		if errors.As(err, &we) {
			w.WriteHeader(we.HTTPStatus) // we.Code says which check failed
			return
		}
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	_ = event
	w.WriteHeader(http.StatusOK)
}
```

- `proofage.VerifyWebhookRequest(r, opts)` reads the body (at most `MaxBodyBytes`, default 1 MiB) and returns `*WebhookEvent`; `proofage.VerifyWebhook(rawBody, header, opts)` takes bytes you already hold; `proofage.WebhookHandler(fn, opts)` is a ready `http.Handler` (401 or the error's status on a failed check, 400 on `INVALID_PAYLOAD`, 500 when `fn` returns an error, 200 otherwise, empty body, method not checked). For a framework that gives only bytes and headers (Fiber), call `signature.VerifyWebhook(rawBody, sig, timestamp, authClient, signature.WebhookOptions{...})` and then `proofage.ParseWebhookEvent(rawBody)`.
- Keys and tolerance fall back to `PROOFAGE_API_KEY`, `PROOFAGE_SECRET_KEY`, `PROOFAGE_WEBHOOK_TOLERANCE` (seconds; default 300, in both directions). A zero, negative, sub-second or unset `Tolerance` means 300 s and **never turns the time check off**; `Tolerance: 300` is 300 nanoseconds in Go, so it is treated as the default too. For a wider window pass a large `time.Duration`.
- Pass the body **exactly as received**. A body that a proxy or framework re-encoded (whitespace removed, `\/` and `\uXXXX` escapes changed) is also accepted when its canonical JSON form (`JSON.stringify(JSON.parse(body))`, number literals kept as written) matches the signature.
- A repeated `X-HMAC-Signature`, `X-Timestamp` or `X-Auth-Client` header is `INVALID_SIGNATURE`.
- Error codes, in check order: `MISSING_SIGNATURE`, `MISSING_TIMESTAMP`, `MISSING_AUTH_CLIENT` (401); `CONFIGURATION_ERROR` (500, keys missing — checked after the three headers); `INVALID_AUTH_CLIENT`, `MISSING_TIMESTAMP` for a timestamp that is not 1 to 12 digits, `TIMESTAMP_TOO_OLD`, `INVALID_SIGNATURE` (401); `INVALID_PAYLOAD` (400, correctly signed but empty, not a JSON object or not decodable); `PAYLOAD_TOO_LARGE` (413).
- `WebhookEvent` (its timestamps are `string`s and its loosely specified blocks typed `any` (normally a `map[string]any`, but `[]any` or nil are possible: use a type assertion, e.g. `if m, ok := ev.ManualModeration.(map[string]any); ok { … }`), so a format change on the sender's side cannot make decoding fail):

```
{
  "verification_id": string,
  "event": string,                      # "status.updated" | "data.updated" | a string added later; never empty after parsing: a payload without event is read as status.updated
  "status": VerificationStatus,         # on data.updated: the current status, unchanged
  "external_id": *string,
  "external_metadata": any,
  "reason": *string,                    # a code only on resubmission_requested, declined, or a review caused by expected details
  "timestamp": string,
  "document": any,           # as Verifications.Document returns it, no media; nil on a body sent before it existed, on a subscription delivery without include_document_data, and when the workspace's webhook_include_document_data is false
  "reauth": any,             # only on a face re-verification; its document fields are all null
  "expected_details": any,   # only when the verification was created with expected details; see Expected details
  "changed_fields": []string,           # only on data.updated: names of what the correction changed (document.fields keys, or type, issuing_country, issuing_subdivision), no values
  "duplicate_detected": bool,           # the three duplicate_* keys appear together
  "duplicate_count": int,
  "duplicate_of": any,       # { verification_id, external_id }
  "fingerprint_signals": any, # nil on a subscription delivery without include_document_data, and when webhook_include_document_data is false
  "manual_moderation": any,  # after a console approve/decline: action, reason, source, performed_by (nil without document data), source_status, source_reason
  DeliveryID: string                    # from X-ProofAge-Webhook-Delivery-Id, not part of the body
  Raw: []byte                           # the body as received
}
```

**Dispatch on `Event` first.** `Event` is never empty: a payload without it (a retry of a delivery created before the field existed) is read as `status.updated`, which is a visible change from SDK versions that left it empty. `status.updated` is every webhook you already know:
the verification moved to `Status`. `data.updated` means someone on the tenant's team corrected document
fields the reader got wrong (console or MCP): `Status` is the current one and a correction never changes
it, `Document` holds the corrected values and `ChangedFields` names what changed. It is not a decision:
update the stored document fields and leave the verification's status alone. A handler that ignores
`Event` sees what looks like a resend of the same status, which it must tolerate anyway (make applying a status
idempotent). An event added later arrives as a plain string.

## SDK identification

Every request carries `X-ProofAge-Sdk: [wrapper tokens ]go/{version}` (wrappers pass
`SDKTokens: []string{"telegram-bot/1.2.0"}`, outermost first; a wrapper token named `go` is dropped, and an
entry that is not `name/version` in printable ASCII is a `*ConfigError`) and
`User-Agent: ProofAge-Go/{version} (Go {x.y.z}; {GOOS}/{GOARCH})` unless you pass `UserAgent`. Neither header is
part of the signature.

## Runtimes

No cgo; no dependency outside the standard library. The client cross-builds for `windows`, `darwin`, `linux`
and `js/wasm` (usable only where Go's `net/http` goes through `fetch`: browsers, Deno, Bun and other fetch-based Wasm hosts; under Node.js Go disables `fetch` and the client has no network, so use a native build there; redirects are followed wherever `fetch` is used); the `signature` subpackage also builds for `wasip1` and
TinyGo. In a `scratch` or distroless image add CA certificates (`/etc/ssl/certs/ca-certificates.crt`) or HTTPS
fails. HMAC-SHA256 and SHA-256 are FIPS 140-3 approved, so Go's `GODEBUG=fips140=on` mode works.

## Keeping this in sync

Implements ProofAge SDK standard v2 (https://github.com/ProofAge/sdk-standard/tree/v2). The standard's fixtures, schemas
and shared paragraphs are vendored under `testdata/sdk-standard/` (`go run ./internal/cmd/syncspec`, with
`PROOFAGE_STANDARD_SRC` pointing at a checkout until the standard is tagged); `standard_test.go` runs every case, and
a test fails when this file stops containing the shared paragraphs above. This SDK skips no kind of the standard
(`pagination.iterate` is `Verifications.All`).

This contract is drift-tested against `openapi.json` by `contract_test.go`, so it stays aligned with the API.
Maintainers refreshing it after an API change: `go run ./internal/cmd/syncspec` (set `PROOFAGE_OPENAPI_SRC` to a
file before the docs are published), then make `contract_test.go`, `types.go` and this file agree; see the
checklist for carrying an API change to every client, `.ai/rules` (api-changes) in the ProofAge app repo.
