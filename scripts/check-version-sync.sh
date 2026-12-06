#!/usr/bin/env bash
# Fails when a version that is pinned in more than one place disagrees:
#
#   scripts/check-version-sync.sh
#
#   - Dockerfile golang:<ver>-alpine: same Go minor as go.mod's `go` line
#     (`go 1.27` or `go 1.27.3`), and not older (the Dockerfile is the source
#     of the patch version: CI's setup-go reads it, so CI tests with the
#     toolchain the image builds with)
#   - the `go` lines of tools/go.mod and tools/kube-linter/go.mod: not newer
#     than the Dockerfile's golang (CI runs those tools with that toolchain)
#   - Dockerfile node:<major>-alpine     = .nvmrc
#   - Valkey and curl images: examples/compose = charts/hush/values.yaml
#   - the unreleased/released version: .release-please-manifest.json =
#     charts/hush/Chart.yaml version and appVersion = web/package.json
#     version = web/package-lock.json version and packages[""].version =
#     docs/openapi.yaml info.version
#
# Dependabot updates the compose and chart images together (a multi-ecosystem
# group: docker-compose and docker, whose Helm values support rewrites
# `tag: X@sha256:...`) but not .nvmrc or the `go` line; this check makes the
# PR that misses a copy fail.
# Every other pin has a single source (tools/go.mod, tools/images.Dockerfile,
# the action SHAs, which zizmor checks). Runs with macOS's bash 3.2 too.
# Needs jq (preinstalled on GitHub's runners).
set -euo pipefail
cd "$(dirname "$0")/.."
command -v jq >/dev/null || { echo "check-version-sync.sh needs jq" >&2; exit 1; }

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
# major.minor of a Go version (1.27 and 1.27.3 -> 1.27), or ""
go_minor() { printf '%s\n' "$1" | sed -nE 's/^([0-9]+\.[0-9]+)(\.[0-9]+)?$/\1/p'; }
# version_le A B: A <= B (dotted numeric versions; 1.27 <= 1.27.0)
version_le() { [ "$(printf '%s\n' "$1" "$2" | sort -V | head -n 1)" = "$1" ]; }
# charts/hush/values.yaml block (valkey|test) -> repository:tag@digest. The
# chart writes these pins as `tag: X@sha256:...` (the form Dependabot's docker
# ecosystem updates); a tag without its digest yields "" and fails the check.
values_image() {
  awk -v blk="$1" '
    /^[a-z]/ { inblk = ($0 ~ "^" blk ":") }
    inblk && $1 == "repository:" { r = $2 }
    inblk && $1 == "tag:" { t = $2; gsub(/["\047]/, "", t) }
    END { if (r != "" && t ~ /@sha256:[0-9a-f]{64}$/) print r ":" t }' charts/hush/values.yaml
}

gomod=$(pick '^go ([0-9.]+)$' go.mod)
golang=$(pick '^FROM .*golang:([0-9.]+)-alpine@.*' Dockerfile)
same "Go minor: go.mod = Dockerfile golang image" "$(go_minor "$gomod")" "$(go_minor "$golang")"
if [ -n "$gomod" ] && [ -n "$golang" ] && ! version_le "$gomod" "$golang"; then
  printf "::error::Go: the Dockerfile's golang %s is older than go.mod's go %s\n" "$golang" "$gomod"
  fail=1
fi
for mod in tools/go.mod tools/kube-linter/go.mod; do
  v=$(pick '^go ([0-9.]+)$' "$mod")
  if [ -z "$(go_minor "$v")" ] || [ -z "$golang" ] || ! version_le "$v" "$golang"; then
    printf "::error::Go: %s's go '%s' must be a version not newer than the Dockerfile's golang '%s'\n" "$mod" "$v" "$golang"
    fail=1
  else
    printf 'ok    Go: %s go %s <= Dockerfile golang %s\n' "$mod" "$v" "$golang"
  fi
done
same "Node: .nvmrc = Dockerfile node image" \
  "$(tr -d '[:space:]' < .nvmrc)" "$(pick '^FROM .*node:([0-9]+)-alpine@.*' Dockerfile)"
same "Valkey image: compose = chart" \
  "$(pick '^ *image: (cgr.dev/chainguard/valkey:.*)$' examples/compose/docker-compose.yml)" "$(values_image valkey)"
same "curl image: compose = chart test pod" \
  "$(pick '^ *image: (docker.io/curlimages/curl:.*)$' examples/compose/docker-compose.yml)" "$(values_image test)"
# 0.0.0 until the first release; release-please bumps all of them.
same "release version: manifest = Chart.yaml version/appVersion = docs/openapi.yaml = web/package.json = web/package-lock.json (version, packages[\"\"].version)" \
  "$(pick '^ *"\.": "([^"]+)"$' .release-please-manifest.json)" \
  "$(pick '^version: ([^ ]+) # x-release-please-version$' charts/hush/Chart.yaml)" \
  "$(pick '^appVersion: "([^"]+)" # x-release-please-version$' charts/hush/Chart.yaml)" \
  "$(pick '^  version: ([^ ]+) # x-release-please-version$' docs/openapi.yaml)" \
  "$(jq -r '.version // empty' web/package.json)" \
  "$(jq -r '.version // empty' web/package-lock.json)" \
  "$(jq -r '.packages[""].version // empty' web/package-lock.json)"

[ "$fail" -eq 0 ] || { echo "version pins are out of sync (see the errors above)" >&2; exit 1; }
echo "all version pins in sync"
