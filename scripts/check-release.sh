#!/usr/bin/env bash
# Refuses a release tag that does not match version.go or the newest CHANGELOG heading, or
# that proxy.golang.org already knows (a published Go module version can never be replaced).
#
#   scripts/check-release.sh v0.1.0
#
# PROOFAGE_GO_PROXY overrides the proxy (default https://proxy.golang.org), for tests.
set -euo pipefail

tag="${1:-}"
if [[ ! "$tag" =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
  echo "usage: $0 vX.Y.Z" >&2
  exit 2
fi
version="${tag#v}"
root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

declared="$(sed -n 's/^const Version = "\(.*\)"$/\1/p' "$root/version.go")"
if [[ "$declared" != "$version" ]]; then
  echo "error: tag $tag does not match version.go ($declared)" >&2
  exit 1
fi

heading="$(grep -m1 '^## \[' "$root/CHANGELOG.md" || true)"
changelog="$(printf '%s\n' "$heading" | sed -n 's/^## \[\([0-9][0-9.]*\)\].*/\1/p')"
if [[ "$changelog" != "$version" ]]; then
  echo "error: the newest CHANGELOG.md heading is [$changelog], not [$version]" >&2
  exit 1
fi

if [[ "$heading" == *Unreleased* ]]; then
  echo "error: the CHANGELOG.md heading for $version still says Unreleased: put the release date there" >&2
  exit 1
fi

proxy="${PROOFAGE_GO_PROXY:-https://proxy.golang.org}"
module="github.com/!proof!age/go-sdk"
status="$(curl -s -o /dev/null -w '%{http_code}' --max-time 20 "$proxy/$module/@v/$tag.info" || true)"
case "$status" in
  200)
    echo "error: $tag is already published on $proxy; take the next version" >&2
    exit 1
    ;;
  404 | 410) ;;
  *)
    echo "error: could not ask $proxy whether $tag exists (HTTP $status)" >&2
    exit 1
    ;;
esac

echo "ok: $tag matches version.go and CHANGELOG.md and is not published yet"
