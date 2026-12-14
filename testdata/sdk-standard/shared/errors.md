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
