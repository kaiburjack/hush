#!/usr/bin/env bash
# Smoke test for examples/compose: generates secrets (if there are none),
# builds and starts the stack, waits for Hush to report healthy, then checks
# with hush-cli that
#   - a one-time text secret opens once and is gone afterwards, and
#   - a file secret round-trips byte for byte,
# and finally takes the stack down again (volumes included) and removes the
# secrets it generated. It runs as its own compose project with its own image
# tags, so your `hush` stack, its volumes and your hush:local image stay as
# they are: it refuses to start when containers, volumes or networks of its
# project name exist already, and only takes down the project it started.
#
#   scripts/compose-smoke.sh
#
# Environment:
#   COMPOSE           compose command (default "docker compose"; e.g. "podman compose")
#   ENGINE            container engine for inspect/logs (default "docker")
#   HUSH_SMOKE_PROJECT  compose project name (default hush-smoke-<pid>, a new
#                     one per run); must not exist yet (no containers, volumes
#                     or networks with its label)
#   HUSH_PORT         published port (default 1337)
#   HEALTH_TIMEOUT    seconds to wait for "healthy" (default 300)
#   HUSH_IMAGE        tag for the Hush image (default hush:smoke)
#   SEAWEEDFS_IMAGE   tag for the SeaweedFS image (default hush-seaweedfs:smoke)
#   COMPOSE_BUILD     1 (default): `up --build`, tagging the images above;
#                     0: use the already built HUSH_IMAGE and SEAWEEDFS_IMAGE
#                     (CI builds them first with the buildx cache)
#   HUSH_SMOKE_URL    skip compose and only run the CLI checks against this URL
#   HUSH_CLI          use this hush-cli binary instead of building one
set -euo pipefail

ROOT=$(cd "$(dirname "$0")/.." && pwd)
COMPOSE_DIR="$ROOT/examples/compose"
read -r -a COMPOSE <<< "${COMPOSE:-docker compose}"
ENGINE=${ENGINE:-docker}
# Not PROJECT: a variable that common is often exported for something else,
# and this script deletes the project's volumes.
PROJECT=${HUSH_SMOKE_PROJECT:-hush-smoke-$$}
case "$PROJECT" in
  *[!a-z0-9_-]* | [!a-z0-9]*)
    echo "HUSH_SMOKE_PROJECT=$PROJECT: use lower-case letters, digits, - and _ (starting with a letter or digit)" >&2
    exit 2 ;;
esac
export HUSH_PORT=${HUSH_PORT:-1337}
HEALTH_TIMEOUT=${HEALTH_TIMEOUT:-300}
HUSH_IMAGE=${HUSH_IMAGE:-hush:smoke}
SEAWEEDFS_IMAGE=${SEAWEEDFS_IMAGE:-hush-seaweedfs:smoke}
SECRETS="$COMPOSE_DIR/secrets"
SECRET_FILES="redis_password valkey_acl s3_secret_key s3_admin_secret s3_identities"
WORK=$(mktemp -d)
STARTED=""
MADE_SECRETS="" # "dir": created secrets/; "files": only the files in it

# The example's compose file plus an override with this run's image tags
# (docker-compose.yml's own hush:local stays untouched).
cat > "$WORK/compose.override.yml" <<EOF
services:
  hush:
    image: $HUSH_IMAGE
  seaweedfs:
    image: $SEAWEEDFS_IMAGE
EOF
compose() {
  (cd "$COMPOSE_DIR" && "${COMPOSE[@]}" -p "$PROJECT" \
    -f docker-compose.yml -f "$WORK/compose.override.yml" "$@")
}

cleanup() {
  rc=$?
  if [ -n "$STARTED" ]; then
    if [ "$rc" -ne 0 ]; then
      echo "::group::compose ps / logs (failure, exit $rc)"
      compose ps -a || true
      compose logs --no-color --tail=200 || true
      echo "::endgroup::"
    fi
    compose down --volumes --remove-orphans || true
  fi
  case "$MADE_SECRETS" in
    dir) rm -rf "${SECRETS:?}" ;;
    files) for f in $SECRET_FILES; do rm -f "${SECRETS:?}/${f:?}"; done ;;
  esac
  rm -rf "${WORK:?}"
  exit "$rc"
}
trap cleanup EXIT
# The EXIT trap then sees a non-zero status and prints the diagnostics.
trap 'exit 130' INT
trap 'exit 143' TERM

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
  # 127.0.0.1: compose publishes on 127.0.0.1 only, and "localhost" may
  # resolve to ::1 first.
  URL="http://127.0.0.1:$HUSH_PORT"
  # `compose down --volumes` below removes everything of this project name:
  # only ever a project this run starts, never one that exists already.
  label="label=com.docker.compose.project=$PROJECT"
  existing=$(
    "$ENGINE" ps -aq --filter "$label"
    "$ENGINE" volume ls -q --filter "$label"
    "$ENGINE" network ls -q --filter "$label"
  ) || fail "cannot list the containers, volumes and networks of project $PROJECT with $ENGINE"
  if [ -n "$existing" ]; then
    fail "compose project $PROJECT already has containers, volumes or networks; not touching them (remove them, or set HUSH_SMOKE_PROJECT to another name)"
  fi
  if [ ! -e "$SECRETS/redis_password" ]; then
    if [ -e "$SECRETS" ]; then MADE_SECRETS=files; else MADE_SECRETS=dir; fi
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
