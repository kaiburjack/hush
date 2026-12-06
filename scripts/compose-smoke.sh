#!/usr/bin/env bash
# Smoke test for examples/compose: generates secrets, builds and starts the
# stack, waits for Hush to report healthy, then checks with hush-cli that
#   - a one-time text secret opens once and is gone afterwards, and
#   - a file secret round-trips byte for byte,
# and finally takes the stack down again (volumes included).
#
#   scripts/compose-smoke.sh
#
# Environment:
#   COMPOSE           compose command (default "docker compose"; e.g. "podman compose")
#   ENGINE            container engine for inspect/logs (default "docker")
#   PROJECT           compose project name (default hush-smoke, so an existing
#                     "hush" stack and its volumes are never touched)
#   HUSH_PORT         published port (default 1337)
#   HEALTH_TIMEOUT    seconds to wait for "healthy" (default 300)
#   COMPOSE_BUILD     1 (default): `up --build`; 0: use the already built
#                     hush:local and hush-seaweedfs:local images (CI builds
#                     them first with the buildx cache)
#   HUSH_SMOKE_URL    skip compose and only run the CLI checks against this URL
#   HUSH_CLI          use this hush-cli binary instead of building one
set -euo pipefail

ROOT=$(cd "$(dirname "$0")/.." && pwd)
COMPOSE_DIR="$ROOT/examples/compose"
read -r -a COMPOSE <<< "${COMPOSE:-docker compose}"
ENGINE=${ENGINE:-docker}
PROJECT=${PROJECT:-hush-smoke}
export HUSH_PORT=${HUSH_PORT:-1337}
HEALTH_TIMEOUT=${HEALTH_TIMEOUT:-300}
WORK=$(mktemp -d)
STARTED=""

compose() { (cd "$COMPOSE_DIR" && "${COMPOSE[@]}" -p "$PROJECT" "$@"); }

cleanup() {
  rc=$?
  if [ -n "$STARTED" ]; then
    if [ "$rc" -ne 0 ]; then
      echo "::group::compose ps / logs (failure)"
      compose ps -a || true
      compose logs --no-color --tail=200 || true
      echo "::endgroup::"
    fi
    compose down --volumes --remove-orphans || true
  fi
  rm -rf "$WORK"
  exit "$rc"
}
trap cleanup EXIT

fail() { echo "FAIL: $*" >&2; exit 1; }

if [ -n "${HUSH_CLI:-}" ]; then
  CLI=$HUSH_CLI
else
  CLI="$WORK/hush-cli"
  (cd "$ROOT" && CGO_ENABLED=0 go build -trimpath -o "$CLI" ./cmd/hush-cli)
fi

if [ -n "${HUSH_SMOKE_URL:-}" ]; then
  URL=$HUSH_SMOKE_URL
else
  URL="http://localhost:$HUSH_PORT"
  if [ ! -e "$COMPOSE_DIR/secrets/redis_password" ]; then
    "$COMPOSE_DIR/init-secrets.sh"
  fi
  STARTED=1
  if [ "${COMPOSE_BUILD:-1}" = 0 ]; then
    compose up --no-build --detach
  else
    compose up --build --detach
  fi
  # By label rather than `compose ps -q hush`: works for docker compose and
  # podman-compose alike.
  cid=$("$ENGINE" ps -q --filter "label=com.docker.compose.project=$PROJECT" \
    --filter label=com.docker.compose.service=hush | head -n 1)
  [ -n "$cid" ] || fail "no hush container"
  echo "waiting up to ${HEALTH_TIMEOUT}s for hush to become healthy"
  deadline=$((SECONDS + HEALTH_TIMEOUT))
  while :; do
    status=$("$ENGINE" inspect -f '{{.State.Health.Status}}' "$cid" 2>/dev/null || echo unknown)
    [ "$status" = healthy ] && break
    [ "$status" = unhealthy ] && fail "hush is unhealthy"
    [ "$SECONDS" -lt "$deadline" ] || fail "hush not healthy after ${HEALTH_TIMEOUT}s (status: $status)"
    sleep 3
  done
  echo "hush is healthy"
fi

# Links go to `open -` on stdin, as the README recommends (keeps keys out of argv).
open_link() { printf '%s\n' "$1" | "$CLI" open "${@:2}" -; }

echo "--- one-time text secret"
secret="smoke-$(openssl rand -hex 16)"
link=$(printf '%s' "$secret" | "$CLI" send --url "$URL" --expiration 1h)
[ -n "$link" ] || fail "send printed no link"
got=$(open_link "$link")
[ "$got" = "$secret" ] || fail "opened text differs"
echo "opened once: ok"
if open_link "$link" > "$WORK/second.out" 2> "$WORK/second.err"; then
  fail "one-time secret opened twice"
else
  rc=$?
fi
[ "$rc" -eq 2 ] || fail "second open: exit $rc, want 2: $(cat "$WORK/second.err")"
grep -q "not found" "$WORK/second.err" || fail "second open: unexpected error: $(cat "$WORK/second.err")"
[ ! -s "$WORK/second.out" ] || fail "second open printed output"
echo "second open refused: ok"

echo "--- file secret"
head -c 3000000 /dev/urandom > "$WORK/in.bin"
link=$("$CLI" send --url "$URL" --expiration 1h --file "$WORK/in.bin")
open_link "$link" -o "$WORK/out.bin"
cmp "$WORK/in.bin" "$WORK/out.bin" || fail "file differs after round trip"
echo "file round trip: ok"

echo "compose smoke test passed"
