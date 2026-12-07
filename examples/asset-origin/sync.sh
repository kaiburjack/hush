#!/bin/sh
# Copies one Hush release's UI files to the asset origin's bucket. Run it in
# CI for every release BEFORE rolling the release out (README.md here).
#
#   IMAGE=ghcr.io/hbtgmbh/hush:1.4.0 BUCKET=s3://hush-assets/hush ./sync.sh
#
# Needs docker (rootless podman: DOCKER=podman RUN_FLAGS=--userns=keep-id)
# and the AWS CLI with credentials that may s3:PutObject under $BUCKET
# (MinIO: set AWS_ENDPOINT_URL). Exits non-zero on any problem.
set -eu
: "${IMAGE:?set IMAGE to the release image}" "${BUCKET:?set BUCKET, e.g. s3://hush-assets/hush}"
DOCKER=${DOCKER:-docker}
RUN_FLAGS=${RUN_FLAGS:-}

out=$(mktemp -d)
trap 'rm -rf "$out"' EXIT
# dash skips the EXIT trap when a signal ends the script: exit instead.
trap 'exit 130' INT
trap 'exit 143' TERM

# 1. Export: the exact embedded bytes plus manifest.json. The image is FROM
#    scratch (no shell), so the binary writes into the mounted directory.
#    It runs as the CI user, so the files are ours to clean up.
# shellcheck disable=SC2086 # RUN_FLAGS is a list of flags
"$DOCKER" run --rm --network none --read-only --user "$(id -u):$(id -g)" $RUN_FLAGS \
  -v "$out:/out" "$IMAGE" -export-assets /out

# 2. Sync, adding files only. Hashed names are immutable: --size-only skips
#    files already there, and there is no --delete (open tabs of older
#    releases still need their files). The .gz siblings are for nginx's
#    gzip_static on a plain directory; S3 can't negotiate them.
cache='public, max-age=31536000, immutable'
sync() { aws s3 sync "$out/assets/" "$BUCKET/assets/" --size-only --no-progress --cache-control "$cache" --exclude '*' "$@"; }
sync --include '*.js' --content-type 'text/javascript; charset=utf-8'
sync --include '*.css' --content-type 'text/css; charset=utf-8'
sync --include '*.txt' --content-type 'text/plain; charset=utf-8' # the passphrase word list
sync --include '*' --exclude '*.js' --exclude '*.css' --exclude '*.txt' --exclude '*.gz' # other types: guessed from the extension

# 3. Keep the manifest (file -> sha384) for retention bookkeeping, outside
#    the served prefix: nginx only serves */assets/*.
build=$(sed -n 's/^ *"build": "\([0-9a-f]*\)".*/\1/p' "$out/manifest.json")
if [ -z "$build" ]; then
  echo "no build ID in the exported manifest.json" >&2
  exit 1
fi
aws s3 cp "$out/manifest.json" "$BUCKET/manifests/$build.json" --no-progress --content-type application/json
echo "synced build $build; now roll out $IMAGE"
