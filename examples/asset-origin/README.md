# Asset origin for zero-downtime updates

During a rolling update, old and new Hush instances answer side by side. A page
from one release asks for its own content-hashed `/assets/` files, and an
instance of the other release doesn't have them, so the page stays blank. With
`http.assets_url`, pages load the bundle from an asset origin that keeps every
release's files. See the README section
[Zero-downtime updates and asset hosting](../../README.md#zero-downtime-updates-and-asset-hosting).

| File | What it is |
|------|------------|
| [`nginx.conf`](nginx.conf) | nginx in front of a private S3 or MinIO bucket |
| [`nginx-dir.conf`](nginx-dir.conf) | nginx serving a directory (no bucket), with `gzip_static` |
| [`sync.sh`](sync.sh) | the CI step: export a release's files from its image and add them to the bucket |

## Setup

1. Create a bucket (here `hush-assets`, prefix `hush/`) with public access blocked. Allow
   only the proxy to read `hush/assets/*`, and don't grant `s3:ListBucket`, so nothing can
   be listed. On AWS, with nginx reaching S3 through a VPC endpoint:

   ```json
   {"Version": "2012-10-17", "Statement": [{
     "Effect": "Allow", "Principal": "*", "Action": "s3:GetObject",
     "Resource": "arn:aws:s3:::hush-assets/hush/assets/*",
     "Condition": {"StringEquals": {"aws:SourceVpce": "vpce-0123456789abcdef0"}}}]}
   ```

   On MinIO, use the same policy with an `aws:SourceIp` condition for the proxy's address.
   CI gets a separate key that may only `s3:PutObject` under `hush/`.
2. Run nginx with [`nginx.conf`](nginx.conf). List your Hush origin(s) in the `$cors_origin`
   map. The pages load the files with `crossorigin="anonymous"` and `fetch()` the passphrase
   word list (`wordlist-<hash>.txt`), both CORS requests, which Subresource Integrity needs
   across origins, so without a matching `Access-Control-Allow-Origin` the browser refuses them.
3. Set `http.assets_url: https://static.example.com/hush` (Helm: `assetsUrl`). Hush adds the
   origin to `script-src`, `style-src` and `connect-src` in its CSP.

## Every release

```sh
IMAGE=ghcr.io/hbtgmbh/hush:1.4.0 BUCKET=s3://hush-assets/hush ./sync.sh &&   # 1. export + 2. sync
  helm upgrade hush oci://ghcr.io/hbtgmbh/charts/hush --version 1.4.0 \
    --reset-then-reuse-values                                                # 3. roll out
```

The order matters: the new release's files must be in the bucket before any new
instance hands out a page, so the rollout only runs when `sync.sh` succeeded (`&&`).
`--version` picks the release's chart, whose `appVersion` is the image tag (leave
`image.tag` unset). `--reset-then-reuse-values` starts from that chart's defaults and
applies your earlier values on top; plain `--reuse-values` would keep the previous
chart's defaults too, e.g. its pinned Valkey image. `hush -export-assets <dir>` writes `assets/*` (the exact embedded
bytes, plus `.gz` siblings for `gzip_static`) and `manifest.json` (file to `sha384`,
version, build ID). It exits non-zero when a file with the same name but other content is
already in `<dir>`. Hashed names are immutable, so that means corruption or tampering.

## Retention

Never delete a release's files while tabs opened from it may still be around: an open
tab loads nothing new until it's reloaded, but code it loads lazily later still needs its
release's files. Keep everything (it's small), or delete only files that no manifest from
the last few months lists (`manifests/<build>.json`, written by `sync.sh`).

## What the bucket is trusted with

Availability, not integrity. Every `<script>` and stylesheet tag in Hush's `index.html`
carries `integrity="sha384-…"`, computed at startup from the bytes embedded in the
binary, and the bundle fetches the word list with the SHA-384 the build put into it. Hush serves `index.html` itself, so the bucket can't change those hashes.
A modified file is refused by the browser, and the worst a compromised bucket or proxy can
do is break the page. Hush also sends `Integrity-Policy: blocked-destinations=(script)`,
so supporting browsers refuse any script that has no integrity metadata.

Hush keeps serving `/assets/` itself, so pages rendered without `assets_url`, for example
by instances of the release before you set it, keep working. Pages rendered with it load
only from the asset origin. There's no automatic fallback: it would need an inline script,
which the CSP forbids. Monitor the asset origin like Hush itself.
