#!/usr/bin/env bash
# Runs the SDK in every environment Go may run it in, against an independent stand-in API.
#
#   runtimes/run.sh            all targets
#   runtimes/run.sh go1.24 fips  only the named targets
#
# Needs: Docker, Go and Node on the host. The stand-in is the Node SDK's runtimes/stand-in.mjs
# (a second implementation of the server's canonical request, in another language); point
# STANDIN at it when the Node SDK is not checked out next to this repository.
#
# Each target prints PASS or FAIL. At the end the stand-in's log is checked: every request it
# refused must be one of the scenario's deliberate wrong-secret requests, and every request
# must carry the Go SDK's User-Agent and X-ProofAge-Sdk.
set -uo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
STANDIN="${STANDIN:-$ROOT/../proofage-node-client/runtimes/stand-in.mjs}"
PORT="${PORT:-8787}"
WORK="$(mktemp -d)"
API_KEY=pk_test_runtime_smoke
SECRET_KEY=sk_test_runtime_smoke
GO_VERSIONS=(1.24 1.25 1.26 1.27)
GOMODCACHE_VOLUME=proofage-go-sdk-modcache

results=()
scenario_runs=0

cleanup() {
  [[ -n "${STANDIN_PID:-}" ]] && kill "$STANDIN_PID" 2>/dev/null
  rm -rf "$WORK"
}
trap cleanup EXIT

record() { # record <target> <exit status>
  if [[ "$2" == 0 ]]; then results+=("PASS  $1"); else results+=("FAIL  $1"); fi
  echo "--> ${results[${#results[@]}-1]}"
}

# scenario_ok reads the scenario's JSON line on stdin and succeeds when it reports ok.
scenario_ok() {
  local line
  line="$(grep '^{"target"' | tail -1)"
  echo "$line" | cut -c1-200
  [[ "$line" == *'"ok":true,"checks":'* ]]
}

docker_env=(-e "PROOFAGE_BASE_URL=http://host.docker.internal:$PORT" -e "PROOFAGE_API_KEY=$API_KEY" -e "PROOFAGE_SECRET_KEY=$SECRET_KEY")
go_docker() { # go_docker <image> <platform> <workdir> <command...>
  local image="$1" platform="$2" workdir="$3"
  shift 3
  docker run --rm --platform "$platform" -v "$GOMODCACHE_VOLUME:/go/pkg/mod" -v "$ROOT:/src" -w "$workdir" \
    "${docker_env[@]}" -e GOFLAGS=-mod=mod "$image" sh -c "$*"
}

wanted() { # wanted <target>: true when no targets were named, or this one was
  [[ ${#SELECTED[@]} -eq 0 ]] && return 0
  local t
  for t in ${SELECTED[@]+"${SELECTED[@]}"}; do [[ "$1" == "$t"* ]] && return 0; done
  return 1
}
SELECTED=(${@+"$@"})

node "$STANDIN" "$PORT" >"$WORK/standin.log" 2>&1 &
STANDIN_PID=$!
for _ in $(seq 50); do grep -q listening "$WORK/standin.log" && break; sleep 0.1; done
grep -q listening "$WORK/standin.log" || { echo "stand-in did not start: $(cat "$WORK/standin.log")"; exit 1; }
docker volume create "$GOMODCACHE_VOLUME" >/dev/null

export PROOFAGE_API_KEY="$API_KEY" PROOFAGE_SECRET_KEY="$SECRET_KEY"

if wanted host; then
  echo "== host ($(go env GOOS)/$(go env GOARCH), $(go env GOVERSION)): tests and scenario"
  (cd "$ROOT" && go vet ./... && go test -race -count=1 ./... >/dev/null) &&
    (cd "$ROOT/runtimes/scenario" && PROOFAGE_BASE_URL="http://127.0.0.1:$PORT" SCENARIO_TARGET=host go run . | scenario_ok)
  record "host $(go env GOOS)/$(go env GOARCH) $(go env GOVERSION)" $?
  scenario_runs=$((scenario_runs + 1))
fi

for v in "${GO_VERSIONS[@]}"; do
  wanted "go$v" || continue
  echo "== go$v linux/arm64: vet, race tests, scenario"
  go_docker "golang:$v" linux/arm64 /src "go vet ./... && go test -race -count=1 ./... >/dev/null && cd runtimes/scenario && SCENARIO_TARGET=go$v-linux-arm64 go run ." | scenario_ok
  record "go$v linux/arm64" $?
  scenario_runs=$((scenario_runs + 1))
done

if wanted amd64; then
  echo "== go1.27 linux/amd64 (emulated): tests and scenario"
  go_docker golang:1.27 linux/amd64 /src "go test -count=1 ./... >/dev/null && cd runtimes/scenario && SCENARIO_TARGET=linux-amd64 go run ." | scenario_ok
  record "go1.27 linux/amd64" $?
  scenario_runs=$((scenario_runs + 1))
fi

for target in 386:linux/386 arm:linux/arm/v7; do
  arch="${target%%:*}" platform="${target#*:}"
  wanted "$arch" || continue
  echo "== $platform (32-bit): tests and scenario"
  (cd "$ROOT" && CGO_ENABLED=0 GOOS=linux GOARCH=$arch GOARM=7 go test -c -o "$WORK/sdk-$arch.test" . &&
    CGO_ENABLED=0 GOOS=linux GOARCH=$arch GOARM=7 go test -c -o "$WORK/sig-$arch.test" ./signature &&
    cd runtimes/scenario && CGO_ENABLED=0 GOOS=linux GOARCH=$arch GOARM=7 go build -o "$WORK/scenario-$arch" .) &&
    docker run --rm --platform "$platform" -v "$WORK:/rt" -v "$ROOT:/src" -w /src "${docker_env[@]}" -e "SCENARIO_TARGET=$platform" alpine:3 \
      sh -c "/rt/sdk-$arch.test -test.count=1 >/dev/null && cd signature && /rt/sig-$arch.test >/dev/null && /rt/scenario-$arch" | scenario_ok
  record "$platform" $?
  scenario_runs=$((scenario_runs + 1))
done

if wanted scratch; then
  echo "== static binary (CGO_ENABLED=0) in a scratch image"
  (cd "$ROOT/runtimes/scenario" && CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -o "$WORK/scenario-static" .) &&
    printf 'FROM scratch\nCOPY scenario-static /scenario\nENTRYPOINT ["/scenario"]\n' >"$WORK/Dockerfile" &&
    docker build -q -t proofage-go-sdk-scratch "$WORK" >/dev/null &&
    docker run --rm "${docker_env[@]}" -e SCENARIO_TARGET=scratch proofage-go-sdk-scratch | scenario_ok
  record "scratch image, static binary" $?
  scenario_runs=$((scenario_runs + 1))
fi

if wanted fips; then
  echo "== FIPS 140-3 only mode: tests and a GOFIPS140 build"
  (cd "$ROOT" && GODEBUG=fips140=only go test -count=1 ./... >/dev/null) &&
    (cd "$ROOT/runtimes/scenario" && GOFIPS140=latest go build -o "$WORK/scenario-fips" . &&
      GODEBUG=fips140=only PROOFAGE_BASE_URL="http://127.0.0.1:$PORT" SCENARIO_TARGET=fips140-only "$WORK/scenario-fips" | scenario_ok)
  record "GODEBUG=fips140=only" $?
  scenario_runs=$((scenario_runs + 1))
fi

if wanted proxy; then
  echo "== HTTP_PROXY from the environment"
  go_docker golang:1.27 linux/arm64 /src/runtimes/scenario \
    "go build -o /tmp/proxy ./proxy && (/tmp/proxy 127.0.0.1:3128 > /tmp/proxy.log &) && sleep 1 &&
     HTTP_PROXY=http://127.0.0.1:3128 SCENARIO_TARGET=http-proxy go run . && echo PROXIED_COUNT=\$(grep -c PROXIED /tmp/proxy.log)" >"$WORK/proxy.out"
  status=$?
  scenario_ok <"$WORK/proxy.out" && [[ $status == 0 ]] && grep -q 'PROXIED_COUNT=[1-9]' "$WORK/proxy.out"
  record "HTTP_PROXY honoured ($(grep -o 'PROXIED_COUNT=[0-9]*' "$WORK/proxy.out"))" $?
  scenario_runs=$((scenario_runs + 1))
fi

if wanted js; then
  echo "== js/wasm in Deno and in Node (net/http over fetch)"
  cp "$(go env GOROOT)/lib/wasm/wasm_exec.js" "$WORK/" &&
    (cd "$ROOT/runtimes/scenario" && GOOS=js GOARCH=wasm go build -o "$WORK/scenario.wasm" .)
  docker run --rm -v "$WORK:/rt" -v "$ROOT/runtimes/deno:/deno" -w /rt "${docker_env[@]}" -e SCENARIO_TARGET=js-wasm-deno \
    denoland/deno:latest run --allow-read --allow-net --allow-env /deno/run.mjs wasm_exec.js scenario.wasm | scenario_ok
  record "js/wasm in Deno" $?
  scenario_runs=$((scenario_runs + 1))
  # Go's net/http turns fetch off when process.argv0 starts with "node" (go.dev/issue/57613), so the
  # client cannot reach the network from Node.js. Checked here so a Go release that changes it shows up.
  (cd "$WORK" && env -i PATH="$PATH" PROOFAGE_BASE_URL="http://127.0.0.1:$PORT" PROOFAGE_API_KEY="$API_KEY" \
    PROOFAGE_SECRET_KEY="$SECRET_KEY" SCENARIO_TARGET=js-wasm-node \
    node "$(go env GOROOT)/lib/wasm/wasm_exec_node.js" scenario.wasm) >"$WORK/node.out" 2>&1
  if grep -q '"ok":true,"checks":' "$WORK/node.out"; then
    results+=("NOTE  js/wasm in Node now reaches the network: update the README")
  else
    results+=("NOTE  js/wasm in Node: no network, as documented (Go disables fetch under node)")
  fi
  echo "--> ${results[${#results[@]}-1]}"
fi

if wanted wasip1; then
  echo "== wasip1: signature tests under wazero"
  go_docker golang:1.27 linux/arm64 /src \
    "GOFLAGS= go install github.com/tetratelabs/wazero/cmd/wazero@latest >/dev/null 2>&1 && export PATH=\$PATH:/go/bin GOWASIRUNTIME=wazero &&
     GOOS=wasip1 GOARCH=wasm go test -count=1 -exec \"\$(go env GOROOT)/lib/wasm/go_wasip1_wasm_exec\" ./signature/"
  record "wasip1 (signature package, wazero)" $?
fi

if wanted tinygo; then
  echo "== TinyGo: signature tests and a wasip1 build run under wazero"
  docker run --rm --user root -v "$GOMODCACHE_VOLUME:/go/pkg/mod" -v "$ROOT:/src" -w /src tinygo/tinygo:latest sh -c \
    "tinygo version && tinygo test ./signature/ && tinygo build -target=wasip1 -o /tmp/tc.wasm ./internal/tinygocheck &&
     GOFLAGS= GOPATH=/go go install github.com/tetratelabs/wazero/cmd/wazero@latest >/dev/null 2>&1 && /go/bin/wazero run /tmp/tc.wasm"
  record "TinyGo (signature package)" $?
fi

if wanted frameworks; then
  echo "== webhook recipes on net/http, chi, gin, echo and Fiber"
  go_docker golang:1.27 linux/arm64 /src/runtimes/frameworks "go vet ./... && go test -count=1 -v ./... | grep -E '^(--- |ok|FAIL)'"
  record "webhook recipes: net/http, chi, gin, echo, Fiber" $?
fi

if wanted cross; then
  echo "== cross builds: windows, darwin/amd64, freebsd (compile only)"
  ok=0
  for t in windows/amd64 windows/arm64 darwin/amd64 freebsd/amd64; do
    (cd "$ROOT" && CGO_ENABLED=0 GOOS=${t%/*} GOARCH=${t#*/} go vet ./... && CGO_ENABLED=0 GOOS=${t%/*} GOARCH=${t#*/} go test -c -o /dev/null .) || ok=1
  done
  record "cross builds (windows, darwin/amd64, freebsd; not run)" $ok
fi

echo "== stand-in log"
curl -s "http://127.0.0.1:$PORT/__log" >"$WORK/log.json"
node -e '
  const log = require(process.argv[1]); const runs = Number(process.argv[2]);
  const refused = log.filter((e) => e.refused);
  const wrongUa = log.filter((e) => !String(e.userAgent).startsWith("ProofAge-Go/") || !String(e.sdk).startsWith("go/"));
  console.log(`${log.length} requests, ${refused.length} refused (expected ${runs}: one wrong-secret request per scenario run), ${wrongUa.length} without the Go SDK headers`);
  process.exit(refused.length === runs && wrongUa.length === 0 ? 0 : 1);
' "$WORK/log.json" "$scenario_runs"
record "stand-in log: only the deliberate refusals" $?

echo
printf '%s\n' "${results[@]}"
for r in "${results[@]}"; do [[ "$r" == FAIL* ]] && exit 1; done
exit 0
