# Changelog

All notable changes to the ProofAge Go SDK are listed here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/); versions follow
[Semantic Versioning](https://semver.org/) (the SDK stays on `v0` until its surface is settled).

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
