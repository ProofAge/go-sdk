# Runtime checks

`run.sh` runs the SDK in every environment Go may run it in and prints PASS or FAIL for each. Run it before a release:

```bash
runtimes/run.sh                 # everything (about 10 minutes, most of it Docker)
runtimes/run.sh go1.24 fips js  # only the named targets
```

It needs Docker, Go and Node on the host, and the Node SDK checked out next to this repository (or `STANDIN=<path to stand-in.mjs>`).

## How it checks

`scenario/` is one program that every target runs. It creates, lists and fetches a verification, uploads an image and downloads it again byte for byte, makes one request with a wrong secret, and verifies, tampers and ages a webhook. It calls the Node SDK's `runtimes/stand-in.mjs`, which is a second implementation of the API's canonical request, written in another language. The stand-in answers 401 to any request whose signature, timestamp or key is wrong. At the end, the script reads the stand-in's log. The only refusals allowed in it are the deliberate wrong-secret requests, one per scenario run, and every request must carry `ProofAge-Go/…` and `go/…`.

| Target | What runs |
|---|---|
| `host` | vet, race tests and the scenario on this machine |
| `go1.24` … `go1.27` | vet, race tests and the scenario on Linux arm64, one Go version each |
| `amd64` | tests and the scenario on Linux amd64 (emulated) |
| `386`, `arm` | the test binaries and the scenario on 32-bit Linux (386, armv7) |
| `scratch` | a `CGO_ENABLED=0` binary in an empty image |
| `fips` | the whole test suite with `GODEBUG=fips140=only`, and a `GOFIPS140=latest` build of the scenario |
| `proxy` | the scenario with `HTTP_PROXY` set; `scenario/proxy` counts what passed through it |
| `js` | the scenario as `js/wasm` in Deno (requests go through `fetch`). Node is also tried: Go's `net/http` turns `fetch` off when started as `node`, so no network is expected there, and the script notes it if a Go release changes that |
| `wasip1` | the `signature` package's tests under wazero |
| `tinygo` | `tinygo test ./signature/`, and the TinyGo wasip1 check program under wazero |
| `frameworks` | the README's webhook recipes on net/http, chi, gin, echo and Fiber (`frameworks/`, a separate module so these dependencies never reach the SDK's `go.mod`) |
| `cross` | compile-only builds for Windows, darwin/amd64 and FreeBSD |

Windows and macOS test runs happen in CI (`.github/workflows/ci.yml`). This script cannot run Windows binaries.

A live check against a real TEST workspace is separate: `go test -tags live ./...` with keys in a gitignored `.env`.
