# Changelog

All notable changes to the ProofAge Go SDK are listed here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/); versions follow
[Semantic Versioning](https://semver.org/) (the SDK stays on `v0` until its surface is settled).

## [0.6.0] - 2027-01-02

Implements ProofAge SDK standard v3.

### Security

- **Breaking:** a webhook signature is now checked against the raw request body only. A body that
  was parsed and re-serialised before verification (by a proxy, or because your framework hands you
  parsed JSON) is refused as `INVALID_SIGNATURE`: pass the raw request body. Direct deliveries are
  unaffected, because ProofAge signs the exact bytes it sends. Before, a signature over the body's
  compact JSON re-encoding was accepted too, so a body with different whitespace or different string
  escapes verified although ProofAge never signed those bytes. The `status` your handler sees could
  not be changed this way.

### Removed

- `signature.CanonicalizeJSON`, which only the removed fallback used.

## [0.5.0] - 2026-12-30

### Added

- `PrivacyMode`, `PrivateDiscardMedia` and `PrivateSkipDeviceSignals` on `WorkspaceInfo` and
  `Verification`: the workspace's privacy settings, and the ones a verification was created with. The two
  options are nil in Protected mode.
- `Verification.PrivateDataDeletedAt`: when Private mode finished deleting the photos, video and document
  data. It is nil until then, and always nil in Protected mode and when `PrivateDiscardMedia` is false.

Earlier versions dropped all four fields from the answer.

## [0.4.0] - 2026-12-29

Implements ProofAge SDK standard v2.

### Added

- `CreateVerificationParams.ExpectedDetails`, the name and date of birth you expect (Identity (KYC)
  workspaces), and `Verification.ExpectedDetails` / `WebhookEvent.ExpectedDetails`, how they compare
  with the document.
- The reason codes `expected_details.name.mismatch`, `expected_details.date_of_birth.mismatch` and
  `expected_details.not_compared`, `ReasonOutcomeReview` and `ReasonScopeExpectedDetails`.

### Changed

- `ReasonInfo.Outcome` can be `review`. Code that treats every outcome other than declined as a
  request to try again must handle it.
- A live verification created with expected details can stay in `review`, with a `reason`.

## [0.3.0] - 2026-12-14

### Added

- `Reason`, `ReasonInfo`, `LookupReason` and `ReasonInfo()` on `Verification` and `WebhookEvent`: every published reason code with its outcome and scope, generated from the API spec.
- `VerificationStatus.IsFinal`, `IsApproved`, `NeedsResubmission`; `FilterableStatuses()`, `SubscribableStatuses()`.
- `Verifications.All`, an `iter.Seq2` over every page.
- Package `proofagetest` with `SignedWebhook`, a signed webhook for tests.
- `Config.RetryAfterCap` (env `PROOFAGE_RETRY_AFTER_CAP`, whole seconds) sets the longest `Retry-After` a call waits for (60 s as before).
- `ErrBadRequest` (400), and `ErrProofAge`, which every error of the SDK matches with `errors.Is`, a failure while a download stream is read included (a local file error of `DownloadMediaTo` is the one exception and is returned as is).
- `Verifications.All` can be ranged over again (every walk starts from page one) and stops with an error on a repeated cursor.
- A retry wait that would run past the context's deadline is not started: the rate-limit error is returned at once.
- `proofagetest.SignedWebhook` takes a `[]byte` or `json.RawMessage` payload as already-encoded JSON; `VerifyWebhook` accepts a hand-built lower-case `http.Header`.

### Changed

- `WebhookEvent.Event` is `status.updated` when the body has no `event`; it is no longer empty.
- A 429 without `Retry-After` is now retried with backoff on every method, whatever its code; only `REAUTH_RATE_LIMITED` is returned at once (with no `RetryAfter`).
- The golden vectors moved to `testdata/sdk-standard/fixtures/hmac-vectors.json`; the bundled `openapi.json` is refreshed; the SDK implements ProofAge SDK standard v1.

## [0.2.0] - 2026-12-11

### Added

- `SetTestOutcomeParams.Document` (`TestDocument`): choose the document values of a test outcome.

## [0.1.0] - 2026-12-06

First release.

### Added

- All 17 operations of the public `/v1` API on `client.Workspace`, `client.Verifications` and
  `client.WebhookSubscriptions`, signed exactly as the API verifies them (HMAC-SHA256 with a timestamp).
- Retries by request kind (GET and keyed creates on 5xx, timeouts and transport errors; other writes only on
  429 and on errors raised before the request was sent), `Retry-After`, linear backoff, one resend after a
  clock-skew refusal (the offset is learned from the `Date` header) and one after `REPLAYED_REQUEST`.
- `WithIdempotencyKey` and automatic UUID v4 idempotency keys on the two create calls.
- Streamed media downloads (`DownloadMedia`) and an atomic `DownloadMediaTo`.
- `proofage.VerifyWebhook`, `VerifyWebhookRequest`, `WebhookHandler` and `ParseWebhookEvent` over `net/http`; the
  `signature` subpackage with the canonical request builders and a webhook verifier that imports no `net/http`
  (builds for `wasip1` and TinyGo, works in FIPS 140-3 mode).
- `Client.Do`, a signed JSON call for fields and endpoints the SDK does not model yet.
- `X-ProofAge-Sdk` and `User-Agent` identification, with wrapper tokens (`Config.SDKTokens`).
- `AGENTS.md` and a bundled `openapi.json`, kept in step with the API by a contract test.

### Notes

- The minimum Go version is 1.24. The first release after 2027-02-10 raises it to Go 1.25: Go 1.24 stays
  supported by this SDK for 12 months after its upstream end of life (2026-02-10).
