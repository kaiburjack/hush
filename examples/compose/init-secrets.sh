#!/bin/sh
# Generates the secrets for the compose stack into ./secrets (directory 0700).
# Run once before `docker compose up` / `podman-compose up`:
#   ./init-secrets.sh            # refuses to overwrite existing secrets
#   ./init-secrets.sh --force    # rotate everything (existing data stays, but
#                                # Valkey/SeaweedFS pick up the new credentials)
set -eu
cd "$(dirname "$0")"
DIR=secrets
if [ -e "$DIR/redis_password" ] && [ "${1:-}" != "--force" ]; then
  echo "secrets already exist in $DIR (use --force to rotate)" >&2
  exit 1
fi
umask 077
mkdir -p "$DIR"
chmod 0700 "$DIR"

rand() { openssl rand -hex 32; }
sha256() { printf %s "$1" | openssl dgst -sha256 -r | cut -d' ' -f1; }

REDIS_PASSWORD=$(rand)
S3_SECRET=$(rand)
S3_ADMIN_SECRET=$(rand)
BUCKET=${S3_BUCKET:-hush}

# Files are written 0600 and then made 0644: compose bind-mounts them with
# their host permissions, and the services read them as non-root UIDs. The
# 0700 directory keeps them private on the host.
write() { printf '%s' "$2" > "$DIR/$1"; chmod 0644 "$DIR/$1"; }

write redis_password "$REDIS_PASSWORD"
write s3_secret_key "$S3_SECRET"
write s3_admin_secret "$S3_ADMIN_SECRET"

# Valkey ACL: only a SHA-256 of the password is stored. The default user can
# do nothing but PING (for the health check); "hush" may only touch hush:* keys
# and no dangerous/admin commands.
write valkey_acl "user default on nopass resetkeys resetchannels -@all +ping
user hush on #$(sha256 "$REDIS_PASSWORD") resetchannels ~hush:* -@all +@read +@write +@keyspace +@hash +@set +@sortedset +@transaction +@scripting +@connection -@dangerous
"

# SeaweedFS S3 identities: Hush may only read/write/list its own bucket; the
# "bootstrap" identity is used once by s3-bootstrap to create the bucket.
write s3_identities "{\"identities\":[
 {\"name\":\"hush\",\"credentials\":[{\"accessKey\":\"hush\",\"secretKey\":\"$S3_SECRET\"}],\"actions\":[\"Read:$BUCKET\",\"Write:$BUCKET\",\"List:$BUCKET\"]},
 {\"name\":\"bootstrap\",\"credentials\":[{\"accessKey\":\"bootstrap\",\"secretKey\":\"$S3_ADMIN_SECRET\"}],\"actions\":[\"Admin\"]}
]}
"
echo "secrets written to $DIR/"
