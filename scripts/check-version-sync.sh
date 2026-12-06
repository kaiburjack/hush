#!/usr/bin/env bash
# Fails when a version that is pinned in more than one place disagrees:
#
#   scripts/check-version-sync.sh
#
#   - Dockerfile golang:<ver>-alpine: same Go minor as go.mod's `go` line,
#     and not older (the Dockerfile is the source of the patch version: CI's
#     setup-go reads it, so CI tests with the toolchain the image builds with)
#   - Dockerfile node:<major>-alpine     = .nvmrc
#   - Valkey and curl images: examples/compose = charts/hush/values.yaml
#   - the unreleased/released version: .release-please-manifest.json =
#     charts/hush/Chart.yaml version and appVersion = web/package.json (+ lock)
#
# Dependabot updates the compose and chart images together (a multi-ecosystem
# group) but not .nvmrc or the `go` line; this check makes the PR that misses
# a copy fail.
# Every other pin has a single source (tools/go.mod, tools/images.Dockerfile,
# the action SHAs, which zizmor checks). Runs with macOS's bash 3.2 too.
set -euo pipefail
cd "$(dirname "$0")/.."

fail=0
# same LABEL VALUE...: all values identical and non-empty
same() {
  local label=$1 first=$2 v
  shift 2
  for v in "$first" "$@"; do
    if [ -z "$v" ] || [ "$v" != "$first" ]; then
      printf '::error::%s: %s\n' "$label" "$(printf "'%s' " "$first" "$@")"
      fail=1
      return
    fi
  done
  printf 'ok    %s: %s\n' "$label" "$first"
}
# first match of an extended regex's group 1 (sed -E), or ""
pick() { sed -nE "s|$1|\\1|p" "$2" | head -n 1; }
# charts/hush/values.yaml block (valkey|test) -> repository:tag@digest
values_image() {
  awk -v blk="$1" '
    /^[a-z]/ { inblk = ($0 ~ "^" blk ":") }
    inblk && /repository:/ { r = $2 } inblk && /tag:/ { t = $2 } inblk && /digest:/ { d = $2 }
    END { print r ":" t "@" d }' charts/hush/values.yaml
}

gomod=$(pick '^go ([0-9.]+)$' go.mod)
golang=$(pick '^FROM .*golang:([0-9.]+)-alpine@.*' Dockerfile)
same "Go minor: go.mod = Dockerfile golang image" "${gomod%.*}" "${golang%.*}"
if [ "$(printf '%s\n' "$gomod" "$golang" | sort -V | head -n 1)" != "$gomod" ]; then
  printf "::error::Go: the Dockerfile's golang %s is older than go.mod's go %s\n" "$golang" "$gomod"
  fail=1
fi
same "Node: .nvmrc = Dockerfile node image" \
  "$(tr -d '[:space:]' < .nvmrc)" "$(pick '^FROM .*node:([0-9]+)-alpine@.*' Dockerfile)"
same "Valkey image: compose = chart" \
  "$(pick '^ *image: (cgr.dev/chainguard/valkey:.*)$' examples/compose/docker-compose.yml)" "$(values_image valkey)"
same "curl image: compose = chart test pod" \
  "$(pick '^ *image: (docker.io/curlimages/curl:.*)$' examples/compose/docker-compose.yml)" "$(values_image test)"
# 0.0.0 until the first release; release-please bumps all of them.
same "release version: manifest = Chart.yaml version/appVersion = web/package.json (+ lock)" \
  "$(pick '^ *"\.": "([^"]+)"$' .release-please-manifest.json)" \
  "$(pick '^version: ([^ ]+) # x-release-please-version$' charts/hush/Chart.yaml)" \
  "$(pick '^appVersion: "([^"]+)" # x-release-please-version$' charts/hush/Chart.yaml)" \
  "$(pick '^  "version": "([^"]+)",$' web/package.json)" \
  "$(pick '^  "version": "([^"]+)",$' web/package-lock.json)"

[ "$fail" -eq 0 ] || { echo "version pins are out of sync (see the errors above)" >&2; exit 1; }
echo "all version pins in sync"
