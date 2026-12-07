# Hush

[![CI](https://github.com/HBTGmbH/hush/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/HBTGmbH/hush/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/HBTGmbH/hush?sort=semver)](https://github.com/HBTGmbH/hush/releases/latest)
[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/HBTGmbH/hush/badge)](https://scorecard.dev/viewer/?uri=github.com/HBTGmbH/hush)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

Self-hosted, end-to-end encrypted secret sharing in the style of Yopass. It includes
Yopass's paid business-license features. Everything is in one Go binary with the
React frontend embedded.

Secrets are encrypted in the browser with AES-256-GCM. The decryption key stays in the
URL fragment, which browsers never send to the server. The server only stores
ciphertext with an expiry, and one-time secrets are deleted on first open.

## Features

| | |
|---|---|
| **Core** | Text and file secrets, one-time or multi-view links, expiry (presets plus custom), optional password (PBKDF2, 600k iterations, mixed with the link key), "share key separately" mode, and an explicit *Reveal* step so link-preview bots don't burn links |
| **Password generator** | "Generate password" fills the secret with a random password or an EFF-wordlist passphrase, and "Generate" fills the link password; `hush-cli send --generate` does the same. Browser and CLI share one generator definition (cryptographic randomness, no modulo bias, every chosen character class guaranteed) and show its strength in bits. `ui.password_generator: false` hides it |
| **OIDC single sign-on** | Any OpenID Connect provider (Entra ID, Google, Okta, Keycloak, …) with PKCE, email-domain and email allow-lists, and verified-email checks. Only creators sign in; recipients never need an account |
| **Branding** | App name, logo, favicon, primary/accent colours, light/dark/system mode, custom CSS and footer text |
| **Audit log** | Structured NDJSON for creates, views, burns, revokes, expiries, logins, denied logins and denied access. Never contains ciphertext |
| **Secret requests** | Ask someone to send *you* a secret. The responder encrypts to your public key with a hybrid post-quantum key exchange (P-256 ECDH + ML-KEM-768); the private key never leaves your browser (export/import to move it). The responder's link pins your key's fingerprint and the request label is end-to-end encrypted |
| **Read receipts** | A private tracking link per secret shows pending, opened, destroyed, expired or revoked, with view times, and can delete the secret early. Signed-in users also get a **My links** dashboard |
| **Signed webhooks** | HMAC-SHA256 signed lifecycle events with retries and per-endpoint event filters |
| **Large files** | Files are streamed and encrypted in 1 MiB chunks. Truncation is detected. Storage is local disk or any S3-compatible service (default limit 100 MiB, configurable) |
| **Ops** | SQLite (default, zero setup), Redis/Valkey (standalone or Sentinel) or in-memory storage; Prometheus metrics; `/livez`, `/healthz` and `/readyz` probes; read-only mode for split read/write deployments; per-client rate limiting with `trusted_proxies`; strict CSP and security headers |

There is no license gate. Every feature is switched on or off in config.

## Install

**Container image** (linux/amd64 and linux/arm64, signed, with SBOM and provenance):

```sh
docker run -p 1337:1337 -v hush-data:/data --read-only --cap-drop ALL \
  --security-opt no-new-privileges ghcr.io/hbtgmbh/hush:latest
```

Tags: `X.Y.Z`, `X.Y`, `X` (from v1), `latest` (releases), `edge` and `sha-<commit>` (every push
to `main`).
In production, pin the digest that `cosign verify` reports (see
[Verifying releases](#verifying-releases)).

**Release binaries:** each [release](https://github.com/HBTGmbH/hush/releases/latest) has
static binaries of the server (`hush_<version>_<os>_<arch>.tar.gz`) and the CLI
(`hush-cli_…`) for Linux, macOS and Windows on amd64 and arm64 (`.zip` on Windows), with
`checksums.txt`, its Sigstore signature and SPDX SBOMs. `hush -version` and
`hush-cli version` print the version.

**CLI with Go** (Go version from `go.mod`):

```sh
go install github.com/HBTGmbH/hush/cmd/hush-cli@latest
```

The server embeds the built web app, so `go install` doesn't work for it; use the image,
a release binary or build from source (below).

**Helm chart** (`oci://ghcr.io/hbtgmbh/charts/hush`, signed, version = Hush release): see
[Kubernetes (Helm)](#kubernetes-helm).

### Verifying releases

Everything is signed keylessly with [Sigstore](https://www.sigstore.dev/) by the Release
workflow on `main`, and carries GitHub build provenance:

```sh
IDENTITY='^https://github\.com/HBTGmbH/hush/\.github/workflows/release\.yml@refs/heads/main$'
ISSUER='https://token.actions.githubusercontent.com'

# Image
cosign verify ghcr.io/hbtgmbh/hush:0.1.0 \
  --certificate-identity-regexp "$IDENTITY" --certificate-oidc-issuer "$ISSUER"
gh attestation verify oci://ghcr.io/hbtgmbh/hush:0.1.0 --repo HBTGmbH/hush

# Binaries: checksums.txt is signed, the archives are covered by it
cosign verify-blob checksums.txt --bundle checksums.txt.sigstore.json \
  --certificate-identity-regexp "$IDENTITY" --certificate-oidc-issuer "$ISSUER"
sha256sum --ignore-missing -c checksums.txt
gh attestation verify hush-cli_0.1.0_linux_amd64.tar.gz --repo HBTGmbH/hush

# Helm chart (OCI artifact; the same package is the release asset hush-0.1.0.tgz)
cosign verify ghcr.io/hbtgmbh/charts/hush:0.1.0 \
  --certificate-identity-regexp "$IDENTITY" --certificate-oidc-issuer "$ISSUER"
gh attestation verify oci://ghcr.io/hbtgmbh/charts/hush:0.1.0 --repo HBTGmbH/hush
```

Release archives are reproducible: they are built with [GoReleaser](https://goreleaser.com/)
(`.goreleaser.yaml`) without cgo, with `-trimpath` and the commit's timestamps, so rebuilding
the release tag reproduces their checksums (same Go version, real `npm run build` output in
`web/dist`; steps in [docs/REPOSITORY_SETUP.md](docs/REPOSITORY_SETUP.md)). `make snapshot`
builds the same set locally, unsigned.

## Quick start

```sh
make build                                     # builds web/dist and bin/hush
./bin/hush                                     # SQLite in ./data/hush.db, files in ./data/files, no login
open http://localhost:1337
```

Development with the built-in **mock** OIDC provider (sign in as any `@example.com` address):

```sh
make dev                       # backend on :1337 with examples/dev.yaml
npm --prefix web run dev       # optional: Vite on :5173 with hot reload, proxied to :1337
```

Docker (from source):

```sh
docker build --build-arg VERSION=dev -t hush .
docker run -p 1337:1337 -v hush-data:/data --read-only --cap-drop ALL \
  --security-opt no-new-privileges hush
```

The image is `FROM scratch`: one static Go binary (pure-Go DNS, no cgo), CA certificates and
an empty `/data` (UID 65532, mode 0700). There is no shell, package manager or libc. It runs
as UID 65532, and the binary is root-owned and read-only. All base images are pinned by
multi-arch digest, the web build runs `npm ci --ignore-scripts`, Go modules are verified, and
the build fails if the binary is dynamically linked. Docker uses the `HEALTHCHECK`, which runs
`/hush -health-check` (database and file store) without a shell. That check is a separate
process and only sees the environment, not the server's arguments: give a container its config
with `HUSH_CONFIG` (`-e HUSH_CONFIG=/etc/hush/hush.yaml`, as the Compose example and the Helm
chart do), not with `-config`, or the check tests the default config instead. With the same
`SOURCE_DATE_EPOCH` and `VERSION`, BuildKit builds are bit-for-bit reproducible.

The 0700 mode only reaches **new** volumes: Docker and Podman copy the image's `/data`
(owner and mode) into a named volume when they first create it, and never again. A volume
created from an older image keeps its old mode (0755); tighten it once (`chmod 0700` on the
volume's directory, for example from a throwaway root container that mounts it) or start
with a new volume. Kubernetes volumes are unaffected: their ownership comes from `fsGroup`,
not from the image.

Podman (with its default OCI image format) drops the image's `HEALTHCHECK`, so the Compose
example declares the same check in `docker-compose.yml`; do the same in your own Podman
setups.

### Docker Compose / Podman: Valkey + S3

`examples/compose/` runs Hush with Valkey (Redis-compatible) for records and SeaweedFS
(S3-compatible) for encrypted files. It works with `docker compose` and `podman-compose`.

```sh
cd examples/compose
./init-secrets.sh               # random secrets into ./secrets (0700)
docker compose up -d --build    # or: podman-compose up -d --build
open http://localhost:1337
```

- **Secrets:** they are compose `secrets:` files read through Hush's `*_file` keys, never
  environment variables or command lines, which `docker inspect` and `ps` would show.
  `.env` holds only non-secret settings (`PUBLIC_URL`, `HUSH_PORT`, `S3_BUCKET`);
  `init-secrets.sh` takes `S3_BUCKET` from the environment or `.env`, like compose. Rotate
  with `./init-secrets.sh --force`, then `docker compose up -d --force-recreate`: every
  service reads its credentials at startup only.
- **Images:**
  - Hush and SeaweedFS run `FROM scratch`. SeaweedFS is repackaged from the pinned official
    image's static `weed` binary.
  - Valkey uses Chainguard's distroless image.
  - Every image is pinned by digest.
- **Every container:** non-root numeric UID, read-only root filesystem, all capabilities
  dropped, `no-new-privileges`, and memory, CPU, PID and open-file limits. The Go services
  set `GOMEMLIMIT` below their memory limit.
- **Network:**
  - Valkey and SeaweedFS sit on an `internal` network with no internet access and no
    published ports.
  - Only Hush is published, and only on `127.0.0.1`. Put a TLS reverse proxy in front of it
    (and list it in `trusted_proxies`), or set `tls.cert`/`tls.key`.
- **Valkey:**
  - Hush logs in as ACL user `hush`. The ACL file stores only a SHA-256 hash of the
    password. The user is limited to `hush:*` keys and denied dangerous commands.
  - The password-less `default` user may only `PING` (for the health check). Protected mode
    is therefore off on purpose.
  - It runs with `maxmemory` plus `noeviction`, so records are never dropped silently and
    writes fail with 507 instead, and with AOF persistence (`appendfsync always`, see
    [Durability](#durability)).
  - Its idle-client `timeout` (300 s) is longer than Hush's pool idle time (240 s).
- **SeaweedFS:**
  - Master, volume and filer listen only on loopback inside their container. Only the S3
    gateway is reachable.
  - Upload and download memory is bounded, and volumes go read-only below 5% free disk.
  - The one-shot `s3-bootstrap` container creates the bucket with an admin identity. Hush's
    own identity can only read, write and list that bucket.
- **Startup and shutdown:**
  - Hush retries Valkey and S3 at startup with backoff (`startup_timeout`).
  - `stop_grace_period: 40s` exceeds Hush's 30 s graceful-shutdown budget. Docker's default
    of 10 s would cut the drain short.
- **Other providers:** to use AWS S3, Cloudflare R2 or another provider, drop the `seaweedfs`
  and `s3-bootstrap` services and point `files.s3` in `hush.yaml` at it with `use_ssl: true`.

### Kubernetes (Helm)

The chart in [`charts/hush`](charts/hush/README.md) is published with every release:

```sh
cosign verify ghcr.io/hbtgmbh/charts/hush:0.1.0 \
  --certificate-identity-regexp '^https://github\.com/HBTGmbH/hush/\.github/workflows/release\.yml@refs/heads/main$' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
helm install hush oci://ghcr.io/hbtgmbh/charts/hush --version 0.1.0 \
  --namespace hush --create-namespace -f values.yaml
helm test hush --namespace hush
```

It runs the image read-only as a non-root user with every capability dropped, mounts
credentials as files (`*_file` keys, from the chart's Secret or your `existingSecret`), restarts
pods when the config changes, and has probes, `GOMEMLIMIT`, Ingress or Gateway API
`HTTPRoute`, NetworkPolicies, a ServiceMonitor and a JSON schema for its values. Three modes:

```yaml
# 1. Default: one pod, SQLite and files on one PVC.
config:
  public_url: https://secrets.example.com
```

```yaml
# 2. Bundled Valkey (hardened single node with an ACL user, password generated and kept
#    across upgrades) for records; files on the PVC, so still one pod.
config:
  public_url: https://secrets.example.com
valkey:
  enabled: true
networkPolicy:
  enabled: true
```

```yaml
# 3. Several pods: external Redis/Valkey and S3, credentials from existing Secrets.
replicaCount: 3
config:
  public_url: https://secrets.example.com
  database: {driver: redis, url: "rediss://redis.example.internal:6380/0", username: hush}
  files:
    driver: s3
    s3: {endpoint: s3.eu-central-1.amazonaws.com, region: eu-central-1, bucket: hush-files,
         access_key: AKIAEXAMPLE, use_ssl: true}
secrets:
  databasePassword: {existingSecret: hush-redis, key: password}
  s3SecretKey: {existingSecret: hush-s3, key: secret-key}
```

The chart refuses combinations that would break: more than one pod with SQLite or the disk
file store, sign-in across pods without `secrets.sessionKey`, secrets written into `config`.
The pod keeps the `RuntimeDefault` seccomp profile; Hush's own [process
sandbox](#process-sandbox) comes on top (on by default; `config.security.landlock` /
`config.security.seccomp` turn a layer off). All values: [charts/hush/README.md](charts/hush/README.md).

### Kubernetes (plain manifest)

Without Helm: a minimal Deployment with the same hardening. It keeps SQLite on a
`ReadWriteOnce` volume, so it runs one replica. For more replicas, use Redis/Valkey and S3
(or the Helm chart above).

```yaml
apiVersion: apps/v1
kind: Deployment
metadata:
  name: hush
spec:
  replicas: 1
  strategy:
    type: Recreate                       # never two pods on one SQLite file
  selector:
    matchLabels: {app: hush}
  template:
    metadata:
      labels: {app: hush}
    spec:
      automountServiceAccountToken: false
      terminationGracePeriodSeconds: 40  # longer than http.shutdown_timeout (30s)
      securityContext:
        runAsNonRoot: true
        runAsUser: 65532
        runAsGroup: 65532
        fsGroup: 65532                   # makes the volume writable for UID 65532
        fsGroupChangePolicy: OnRootMismatch
        seccompProfile:
          type: RuntimeDefault
      containers:
        - name: hush
          image: ghcr.io/hbtgmbh/hush:X.Y.Z@sha256:<digest>  # the digest cosign verified
          env:
            - name: HUSH_PUBLIC_URL
              value: https://secrets.example.com
            - name: GOMEMLIMIT           # below the memory limit
              value: 200MiB
          ports:
            - name: http
              containerPort: 1337
          securityContext:
            readOnlyRootFilesystem: true
            allowPrivilegeEscalation: false
            capabilities:
              drop: [ALL]
          resources:
            requests: {cpu: 100m, memory: 128Mi}
            limits: {memory: 256Mi}
          startupProbe:
            httpGet: {path: /livez, port: http}
            periodSeconds: 2
            failureThreshold: 45         # startup_timeout (60s) plus margin
          livenessProbe:
            httpGet: {path: /livez, port: http}   # never /healthz: a store outage must not restart every pod
            periodSeconds: 10
          readinessProbe:
            httpGet: {path: /readyz, port: http}
            periodSeconds: 2             # well below http.shutdown_delay (5s)
          volumeMounts:
            - name: data
              mountPath: /data
      volumes:
        - name: data
          persistentVolumeClaim:
            claimName: hush-data
```

- **Config and secrets:** mount a ConfigMap with `hush.yaml` read-only (for example at
  `/etc/hush`, with `HUSH_CONFIG=/etc/hush/hush.yaml`). Mount Secrets as files and point the
  `*_file` keys at them, as the Compose example does. Don't use environment variables.
- **Probes:** all plain HTTP, no exec. `/livez` (startup and liveness) answers 200 whenever
  the process serves HTTP and never touches the database: restarting pods can't fix a Redis or
  disk outage, and restarting all of them at once only slows the recovery. `/readyz` turns 503
  on SIGTERM, so the Service stops routing to the pod before Hush drains its connections.
  `/healthz` also checks the database; use it for monitoring, not for liveness.

## Configuration

Start with `hush -config hush.yaml` (or set `HUSH_CONFIG`; in a container always
`HUSH_CONFIG`, which the image's health check reads too). `examples/production.yaml`
documents every key except `auth.mock` (the local mock IdP, in `examples/dev.yaml` only).

- Values like `${OIDC_CLIENT_SECRET}` are filled in from the environment. Startup fails
  if a referenced variable is unset. References inside comments (full-line or trailing) are
  ignored.
- Relative paths (`database.path`, `files.dir`) are resolved against the working directory at
  startup. The defaults, `data/hush.db` and `data/files`, land in `./data`; in the container
  image (working directory `/`) in `/data`. The image sets no `HUSH_*` variables, so the
  config file always takes effect.
- These environment variables override the file:
  - strings: `HUSH_ADDR`, `HUSH_PUBLIC_URL`, `HUSH_FRONTEND_URL`, `HUSH_DATABASE_DRIVER`, `HUSH_DATABASE_PATH`,
    `HUSH_DATABASE_URL`, `HUSH_DATABASE_USERNAME`, `HUSH_LOG_LEVEL`, `HUSH_LOG_FORMAT`,
    `HUSH_OIDC_CLIENT_SECRET`, `HUSH_SESSION_KEY`, `HUSH_SMTP_PASSWORD`,
    `HUSH_CLIENT_IP_HEADER`, `HUSH_CLIENT_IP_PROTO_HEADER`, `HUSH_HTTP_ASSETS_URL`,
    `HUSH_HTTP_HTML_CACHE_CONTROL`;
  - durations: `HUSH_HTTP_IDLE_TIMEOUT`, `HUSH_HTTP_READ_HEADER_TIMEOUT`,
    `HUSH_HTTP_API_READ_TIMEOUT`, `HUSH_HTTP_API_WRITE_TIMEOUT`,
    `HUSH_HTTP_TRANSFER_IDLE_TIMEOUT`, `HUSH_HTTP_SHUTDOWN_TIMEOUT`,
    `HUSH_HTTP_SHUTDOWN_DELAY`, `HUSH_HTTP_SHUTDOWN_DRAIN`, `HUSH_DATABASE_CONN_MAX_IDLE_TIME`,
    `HUSH_STARTUP_TIMEOUT`, `HUSH_LIMITS_UPLOAD_WINDOW`, `HUSH_PROXY_PROTOCOL_HEADER_TIMEOUT`,
    `HUSH_FILES_SWEEP_INTERVAL`;
  - booleans (`true`/`false`): `HUSH_POLICY_PREFETCH_SECRET`, `HUSH_PROXY_PROTOCOL_ENABLED`,
    `HUSH_PROXY_PROTOCOL_REQUIRED`, `HUSH_SECURITY_LANDLOCK`, `HUSH_SECURITY_SECCOMP`,
    `HUSH_FILES_SWEEP`;
  - lists (comma-separated; empty clears the list): `HUSH_PROXY_PROTOCOL_TRUSTED`
    (addresses/CIDRs), `HUSH_HTTP_CORS_ALLOWED_ORIGINS` (origins).
- Durations accept Go syntax plus `d` and `w`, e.g. `90m`, `7d`, `2w`.
- Secrets can come from files (Docker/Compose/Kubernetes secrets): every secret key has a
  `*_file` twin: `database.password_file`, `database.sentinel_password_file`, `files.s3.secret_key_file`,
  `auth.client_secret_file`, `auth.session_key_file`, `auth.api_tokens_file` (one
  `name:secret` per line, `#` comments), `smtp.password_file`, `webhooks[].secret_file`.
  Set one or the other, not both.
- `log_level` (`debug`, `info`, `warn`, `error`; default `info`) sets the operational log on
  stderr; `-debug` overrides it. `log_format` (`text`, default, or `json`: one object per line)
  sets its format. Timestamps are UTC, like the audit log and webhooks. A YAML type error never
  echoes the offending value (it may be a misplaced secret).
- **Request IDs:** every response carries `X-Request-ID` (a valid one from a `trusted_proxies`
  proxy is kept, otherwise one is generated). The access log (Debug: method, route pattern,
  status, duration, bytes; the client IP only with `audit.log_ip`) and error lines logged while
  handling a request carry it as `request_id`, so a user's report can be matched to the log.
  Status 499 in the access log and metrics means the client went away before the answer.
- The startup line summarises the setup: database and files driver, audit output, metrics,
  number of webhooks (never their URLs), PROXY protocol on/off, log level and format, and
  which [process sandbox](#process-sandbox) layers are active (`sandbox=landlock:v6+seccomp`).
- `security.landlock` and `security.seccomp` (both default `true`) control the process
  sandbox. Turning one off is allowed and logs a startup warning.
- `public_url`, `links_url`, `frontend_url` and `http.cors.allowed_origins` entries must be bare
  origins (`https://host[:port]`, no path).

### OIDC setup

1. Register a confidential web client with your IdP. Set the redirect URI to
   `{public_url}/auth/callback` and request the scopes `openid email profile`.
2. Set `auth.enabled`, `issuer`, `client_id`, `client_secret` and a random
   `session_key` (at least 32 characters, the same on every replica).
3. Optionally restrict sign-in with `allowed_domains` and/or `allowed_emails`.
   Allow-lists are checked again on every request, so removing a domain takes effect
   immediately.

Users are identified by the provider's issuer + subject, not by email, so ownership
can't be taken over by someone who manages to get the same email claim. Logins need
`email_verified: true` by default. Entra ID doesn't send that claim: add the optional
ID-token claim `xms_edov` in the app registration and set
`verified_email_claim: xms_edov`. Also pin `issuer` to your tenant (never `/common`).
Setting `require_verified_email: false` trusts the email claim blindly and logs a warning.

Sessions are signed cookies (`__Host-hush_session` over HTTPS). Signing out revokes
the session server-side, so a copied cookie stops working too. Signing in again revokes
the previous session. Session cookies are ignored on requests coming from other sites.

### Behind a reverse proxy

List your proxies in `trusted_proxies` (IPs or CIDRs). The client-address header and the
scheme header are only believed when the request comes directly from one of them. Otherwise a
client could pick its own IP for rate limiting, quotas and the audit log.

```yaml
trusted_proxies: ["10.0.0.0/8"]     # exactly the proxy hops in front of Hush
client_ip:
  header: X-Forwarded-For           # default; HUSH_CLIENT_IP_HEADER
  proto_header: X-Forwarded-Proto   # default (Forwarded's proto= with header: Forwarded); HUSH_CLIENT_IP_PROTO_HEADER
```

* **List headers** (`X-Forwarded-For`, `Forwarded` per RFC 7239): every proxy appends. Hush
  walks the hops right to left, skips trusted proxies, and takes the first untrusted address.
  Anything further left may come from the client and is ignored. A malformed hop (and, in
  `Forwarded`, `unknown` or an obfuscated `_name`) stops the walk at the last good address.
* **Single-value headers** (everything else: `X-Real-IP`, `CF-Connecting-IP`, ...): the proxy
  must **overwrite** the header, never pass a client's value through. With several values the
  last one counts (the closest proxy's). An invalid value falls back to the proxy's address.
* **Scheme header** (`client_ip.proto_header`, default `X-Forwarded-Proto`; with
  `header: Forwarded`, its `proto=`): also only from a trusted proxy, and only the rightmost
  value counts (the last header line, last comma-separated element: the one the closest proxy
  set or appended). A client-sent `https` to its left is ignored, so the proxy must set or
  append the scheme it received.
* `trusted_proxies` must list exactly the proxy hops in front of Hush, nothing wider. A
  `client_ip.header` other than the default without `trusted_proxies` is refused at startup.
  `Host`, `Cookie`, `Authorization`, `Content-*` and hop-by-hop headers are refused as well.
* The address is normalised (IPv4-mapped IPv6 becomes IPv4, zones are dropped) and used for
  rate limits (per address/IPv6 /64 and per /48), byte quotas, the audit log and webhooks
  (with `audit.log_ip`), and the access log. Connection caps (`http.max_connections_per_ip`)
  see the packet source (or the PROXY protocol client, below); trusted proxies are exempt from them.

| In front of Hush | `client_ip.header` | Notes |
|---|---|---|
| nginx | `X-Real-IP` (`proxy_set_header X-Real-IP $remote_addr;`) or the default with `proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;` | behind another proxy use `real_ip_header`/`set_real_ip_from` there |
| HAProxy | default (`option forwardfor`) | |
| Traefik, Caddy | default | both append to `X-Forwarded-For` and set `X-Forwarded-Proto` |
| Envoy | default, or `X-Envoy-External-Address` | with `use_remote_address: true` Envoy appends the address it saw to `X-Forwarded-For` (`xff_num_trusted_hops` if more proxies are in front of it); `X-Envoy-External-Address` is only set for external requests. Tested with Envoy 1.38 |
| Istio ingress gateway | default | set the gateway's `gatewayTopology.numTrustedProxies` (mesh config or the `proxy.istio.io/config` pod annotation) to the number of proxies in front of it. In `trusted_proxies`, list the address Hush's sidecar connects from and, if the sidecar adds the gateway's address to `X-Forwarded-For`, the gateway pods. Check the result as described below |
| AWS ALB | default | list the ALB subnets in `trusted_proxies` |
| GCP load balancer | default | the LB appends `<client>, <lb>`; list Google's LB ranges |
| Azure Front Door | `X-Azure-ClientIP`, or the default | |
| Cloudflare | `CF-Connecting-IP` | list Cloudflare's published ranges; `X-Forwarded-Proto` is set |
| Akamai, Cloudflare Enterprise | `True-Client-IP` | |
| Fastly | `Fastly-Client-IP` | overwrite it in VCL (`set req.http.Fastly-Client-IP = client.ip;`) |

**Checking which address Hush sees:** with `log_level: debug` and `audit.log_ip: true`, every request logs an
`msg=http … ip=<address>` line. Send a request through your proxy chain with a forged
`X-Forwarded-For: 203.0.113.9`: the line should show your real address, never `203.0.113.9`
and never a proxy's own address.

### Behind a load balancer (PROXY protocol)

L4 load balancers (TCP mode) add no HTTP headers. They can put the client address in a PROXY
protocol header (v1 or v2) in front of the TCP stream, before any TLS handshake. Enable it and
list the load balancers' addresses:

```yaml
proxy_protocol:
  enabled: true                      # default false; HUSH_PROXY_PROTOCOL_ENABLED
  trusted: ["10.0.1.0/24"]           # the load balancers (required); HUSH_PROXY_PROTOCOL_TRUSTED
  required: true                     # default: a trusted peer without a header is closed
  header_timeout: 5s                 # default; at most http.read_header_timeout
```

* From a peer in `trusted`, the header's source address becomes the client address. A LOCAL
  header (the balancer's own health check) and `UNKNOWN` keep the balancer's address. With
  `required: false` a trusted peer may also connect without a header (health checks that send
  none). A header that doesn't arrive within `header_timeout`, or is malformed, truncated or
  oversized, closes the connection.
* From any other peer, a PROXY header closes the connection (it would be spoofing). Clients
  without one, local health checks and `hush -health-check` keep working.
* `trusted_proxies` and `client_ip.header` apply on top: behind CDN → NLB → Hush, list the
  CDN's ranges in `trusted_proxies` and the NLB in `proxy_protocol.trusted`.
* `max_connections_per_ip` counts the client the header names; the balancers themselves are
  exempt, and their idle connections are closed last at `max_connections`.
* HTTPS for secure cookies and HSTS: a v2 header with the `PP2_TYPE_SSL` TLV saying the client
  used TLS (HAProxy `send-proxy-v2-ssl`) counts like `X-Forwarded-Proto: https`. Balancers that
  terminate TLS without that TLV: with an `https` `public_url`, cookies are `Secure` anyway.
* The separate metrics listener (`metrics.addr`) never expects a header.

> **Warning:** a port with PROXY protocol enabled must only be reachable through the load
> balancer, or `trusted` must list exactly the balancers' addresses. Anyone who can connect
> from an address in `trusted` can claim any client address.

| Load balancer | Enable sending the header | `proxy_protocol.trusted` |
|---|---|---|
| HAProxy (`mode tcp`) | `server hush 10.0.2.5:1337 send-proxy-v2` (`send-proxy-v2-ssl` adds the TLS TLV; `check-send-proxy` for health checks) | the HAProxy hosts |
| AWS NLB | target group attribute `proxy_protocol_v2.enabled = true`. Health checks carry the header too (without client data), so `required: true` works. Hush trusts the header by TCP peer, so set `preserve_client_ip.enabled = false`: connections must come from the NLB's addresses, not the client's | the NLB's subnets |
| nginx `stream` | `proxy_protocol on;` in the `server {}` that `proxy_pass`es to Hush | the nginx hosts |
| Traefik v3 (TCP router) | a TCP `serversTransport` with `proxyProtocol: {version: 2}`, referenced from the service's `loadBalancer.serversTransport` | the Traefik pods/hosts |
| ingress-nginx | TCP passthrough: `tcp-services` entry `"443": "ns/hush:1337::PROXY"` (format `ns/svc:port:[decode]:[encode]`; the 2nd `PROXY` sends the header to Hush). Its `use-proxy-protocol: "true"` only makes the controller *accept* PROXY from a cloud LB; for HTTP routing to Hush use `trusted_proxies` instead | the controller pods |
| GCP | TCP/SSL proxy LB: `gcloud compute target-tcp-proxies update ... --proxy-header=PROXY_V1` (v1). TCP health checks have their own `--proxy-header` (default `NONE`): set `PROXY_V1` there too, or use `required: false` | global: proxies `35.191.0.0/16`, `130.211.0.0/22`; health checks `35.191.0.0/16`, `2600:2d00:1:b029::/64`. Regional: the proxy-only subnet |
| Hetzner | LB service option "Proxy Protocol" (`hcloud load-balancer add-service --proxy-protocol`; Kubernetes: `load-balancer.hetzner.cloud/uses-proxyprotocol: "true"`) | the LB's private network IP |
| DigitalOcean | LB setting "Proxy Protocol" (API `enable_proxy_protocol`; Kubernetes: `service.beta.kubernetes.io/do-loadbalancer-enable-proxy-protocol: "true"`). Only HTTP load balancers (`REGIONAL`) support it; on DOKS 1.33+ also set `service.beta.kubernetes.io/do-loadbalancer-type: "REGIONAL"` | the LB's VPC address |
| Envoy | on the cluster: `transport_socket` `envoy.transport_sockets.upstream_proxy_protocol` (`ProxyProtocolUpstreamTransport`, `config: {version: V2}` or `V1`, wrapping `envoy.transport_sockets.raw_buffer`, or `tls` for upstream TLS). Tested with Envoy 1.38, v1 and v2 | the Envoy hosts |
| Istio | a mesh sidecar doesn't send PROXY to the app; use the HTTP headers above. `gatewayTopology.proxyProtocol: {}` makes the *ingress gateway* accept PROXY from a cloud L4 LB in front of it; that's Istio's setting, not Hush's | — |

The built-in limits aren't meant to replace limits at your ingress. On a public instance,
also require sign-in for creating (`auth.require_for_create`), keep `max_file_bytes` and
`max_expiry` modest, or disable files.

### Timeouts and connections (`http:`)

| Key | Default | |
|---|---|---|
| `idle_timeout` | 10m | keep-alive idle (HTTP/1.1 and HTTP/2) |
| `read_header_timeout` | 10s | request headers and TLS handshake |
| `api_read_timeout` / `api_write_timeout` | 30s / 60s | API calls (not file transfers) |
| `transfer_idle_timeout` | 60s | a file upload/download without progress is cut |
| `max_connections` / `max_connections_per_ip` | 2048 / 64 | at `max_connections`, the connection idle longest (at least 1 s) is closed to admit the new one; if none is idle, and over the per-IP cap, the new connection is closed at once. Trusted proxies and PROXY protocol load balancers are exempt from the per-IP cap (and their idle connections are closed last); `max_connections` is clamped below `ulimit -n` (with a warning) |
| `max_concurrent_streams` | 100 | concurrent HTTP/2 streams per connection |
| `shutdown_timeout` / `shutdown_delay` / `shutdown_drain` | 30s / 5s / 15s | see below |

Rules for proxies and load balancers:

* `idle_timeout` must be **longer** than the keep-alive idle timeout your proxy or load
  balancer uses towards Hush (AWS ALB 60 s, nginx `keepalive_timeout` 60 s). Otherwise the
  proxy reuses a connection Hush has just closed, and users see sporadic 502s.
* `transfer_idle_timeout` must be at least the proxy's read/send timeouts
  (`proxy_read_timeout`, `proxy_send_timeout`), and those at least `api_write_timeout`.
* Client pools time out before servers. Hush's own outbound pools follow this
  (`database.conn_max_idle_time` 4m, S3 30 s, OIDC 30 s); keep it that way for anything
  between your users and Hush.

### Startup, shutdown and health checks

* **Startup:** Redis and S3 are retried with backoff (0.5 s doubling to 5 s, with jitter) for
  up to `startup_timeout` (60s), so Hush can start before its dependencies. Each attempt is
  logged without credentials. The file-naming key is loaded from the database (created on
  first start) before Hush serves.
* **`/livez`** is liveness: `ok` whenever the process serves HTTP (also while draining), with
  no database access. Point Kubernetes liveness and startup probes at it.
  **`/healthz`** is health: `ok`, or 503 (JSON `{"code":"unavailable"}`, `Retry-After: 5`)
  when the database is unreachable; for monitoring and alerts, not for restarts.
  **`/readyz`** is readiness: 503 `draining` once shutdown has begun. Point load-balancer health
  checks and Kubernetes readiness probes at `/readyz`. `hush -health-check` (for container
  `HEALTHCHECK`) also checks the database and the file store.
* **Shutdown** on SIGTERM/SIGINT: `/readyz` turns 503 while Hush keeps serving for
  `shutdown_delay`, so load balancers stop routing to it. Then for up to `shutdown_drain`
  responses carry `Connection: close`, and HTTP/2 clients get GOAWAY. In-flight requests and
  uploads get the rest of `shutdown_timeout`. Whatever is still running then is cut (logged,
  exit code 1). Queued mails and webhooks are flushed last. A second signal exits at once.
* `shutdown_delay + shutdown_drain` must be less than `shutdown_timeout`, and Docker's
  `stop_grace_period` or Kubernetes' `terminationGracePeriodSeconds` must be **longer** than
  `shutdown_timeout`. Docker's default is only 10 s.

### Limits and quotas

| Key | Default | Over it |
|---|---|---|
| `rate_limit.per_minute` / `burst` | 30 / 10 | every state-changing API call, any call with `Authorization`, login and callback, per client (IPv4 address, IPv6 /64) → 429 + `Retry-After` |
| `rate_limit.requests_per_minute` / `requests_burst` | 600 / 120 | every `/api` and `/auth` request per client → 429 |
| `rate_limit.tokens.<name>` | `per_minute`/`burst` | per API token budget → 429 |
| `rate_limit.prefix_multiplier`, `aggregate_ipv4`, `max_tracked_clients` | 8, false, 100000 | an IPv6 /48 (with `aggregate_ipv4`, an IPv4 /24) shares 8 clients' budget |
| `limits.max_secret_bytes` / `max_file_bytes` | 1 MiB / 100 MiB | encrypted text of signed-in creators, API tokens and their request replies / a file → 413 |
| `limits.max_secret_bytes_anonymous` | 64 KiB | encrypted text of signed-out creators and responders (never above `max_secret_bytes`) → 413; the web app shows the limit that applies |
| `limits.max_total_bytes` | 0 (off) | all stored bytes, text and files (released on burn, revoke and expiry, re-derived hourly) → 507 `storage_full` |
| `limits.bytes_per_ip_per_hour` | 1 GiB | text and file bytes per client per hour, and the same per signed-in owner or API token → 429 `quota_exceeded` (a create that fails is refunded) |
| `limits.bytes_per_ipv6_48_per_hour` | 4 GiB | the same bytes for all clients in one IPv6 /48 together (a host can rotate through its /64s) → 429 `quota_exceeded` |
| `limits.upload_window` | 1h | a file must be uploaded within this, else its secret is deleted and its reserved bytes released; a request answered with a file is `fulfilling` until then and reopens (`request.reopened`) |
| `limits.max_live_secrets_per_owner` / `max_live_requests_per_owner` | 1000 / 100 | unexpired secrets / open requests per owner or token → 429 `quota_exceeded` |
| `limits.max_concurrent_transfers_per_ip` | 8 | simultaneous uploads + downloads → 429 |
| `limits.min_transfer_bytes_per_sec` | 1024 | a transfer averaging less after 30 s is cut (an upload gets 408 `too_slow`) |
| `files.min_free_bytes` | 1 GiB | disk driver: uploads that would leave less free space → 507 |
| `smtp.max_per_minute` | 60 | all mail; plus 50 notification mails per address per day and 10 code mails per address (100 per sender) per day; the rest is dropped and counted |
| `requests.max_note_length` / `max_label_length` | 1000 / 100 | characters → 400 |

A Redis that is full (`maxmemory` with `noeviction`), a full SQLite disk or a full file store
answers 507 `storage_full`, never 404.
Dashboard lists show the newest 500 entries (`truncated: true` when there are more).

### Durability

With SQLite, every write is on disk before Hush answers: each transaction's commit fsyncs
the write-ahead log (`synchronous=FULL`; concurrent writes share one commit and one fsync).
A created secret, a one-time secret burned by opening it, a deletion, a request's reply and the
quota counters therefore survive a crash of Hush, of the OS or a power loss, as far as the disk
honours flushes (no volatile write cache that ignores them). With Redis/Valkey, durability is
the server's: `appendonly yes` with `appendfsync always` gives the same guarantee, and the
Helm chart's bundled Valkey and the Compose example run that way. Valkey's default `everysec`
can lose the last second (a burned secret can come back), and without persistence a restart
loses everything; check this on a Redis/Valkey you run yourself. The `memory` store keeps
nothing across restarts.

### Storage errors and retries

Only a missing record is reported as 404. A storage outage answers 503 `unavailable` with
`Retry-After: 5`, so clients retry instead of telling the user the secret is gone. Opening a
one-time secret is never retried by the server: if the connection to Redis drops after the
burn was sent, the outcome is unknown and Hush answers 503 `outcome_unknown`: the secret may
already have been consumed. The file store (disk, S3) is treated the same way: an outage on
upload or download is 503 (a one-time download can be retried with the same token), never 400
or 404. A stored record that no longer decodes answers 500 `internal` once (logged) and is then
expired. `policy.prefetch_secret: false` makes
`GET /api/secrets/{id}` (the status check before opening) answer 404 for every ID.

Error codes (`{"error": "…", "code": "…"}`): `bad_request` (400; 415 for a wrong
`Content-Type`), `unauthorized` (401), `recipient_required` (401: a restricted secret's
recipient must sign in or verify an email code), `forbidden`, `read_only`, `not_recipient`
(signed in as someone else) and `invalid_code` (wrong or expired email code) (403),
`not_found` (404), `too_slow` (408, file uploads), `not_ready` and `conflict` (409),
`key_changed` (412), `too_large` (413), `rate_limited` and `quota_exceeded` (429), `internal`
(500), `unavailable` and `outcome_unknown` (503), `storage_full` (507), and for file uploads
`already_uploaded` (409: a retry after a lost success; treat as done) and
`upload_in_progress` (409 with `Retry-After`: retry with the same token). Details in
[DESIGN §2](docs/DESIGN.md).

A file must be uploaded within `limits.upload_window` (1h) of creating its secret; until then
its declared size counts against the quotas. An upload whose server instance crashed is taken
over by the next attempt with the same token once it is older than `http.transfer_idle_timeout`.
The creator can delete an unfinished (or any) file secret with its upload token,
`DELETE /api/secrets/{id}` with `X-Upload-Token` (the web app's "Start over"; no read receipt
needed).

A request answered with a file is `fulfilling` until its file is uploaded (`fulfilled` after).
The responder can retry the upload with the same token; if it doesn't arrive within
`limits.upload_window`, the request reopens.

### Redis Sentinel

Hush finds the Redis/Valkey primary through Sentinel when `database.url` has a `master_name`
parameter (the same URL syntax as Yopass). The host is the first Sentinel; list every other
Sentinel in an `addr` parameter, so the primary can still be found while one is down:

```yaml
database:
  driver: redis
  url: redis://sentinel-1:26379/0?master_name=mymaster&addr=sentinel-2:26379&addr=sentinel-3:26379
  username: hush                                  # the primary's ACL user (or ?username=)
  password_file: /run/secrets/redis_password      # the primary's password (or ?password=)
  sentinel_password_file: /run/secrets/sentinel_password   # the Sentinels' (or userinfo in the URL)
```

* **Credentials:** the URL's `user:password@` authenticates against the Sentinels, its
  `username`/`password` parameters against the primary (and replicas). `database.username`,
  `password` and `password_file` always mean the primary and override the parameters;
  `database.sentinel_username`, `sentinel_password` and `sentinel_password_file` override the
  userinfo. Percent-encode `@ : / & ? #` in passwords inside the URL. Logs and errors show the
  URL with every password replaced. A Sentinel ACL user needs the lookup commands plus
  `subscribe`/`ping` and the `+switch-master` channel (`&+switch-master`; Redis 7 and Valkey
  give new users no channels by default).
* **TLS:** `rediss://` for the Sentinels and the data nodes. Certificates must be valid for the
  address Sentinel announces for the primary (an IP unless `announce-hostnames yes`).
* **Refused:** `replica_only`, `route_by_latency`, `route_randomly` and
  `use_disconnected_replicas`. Hush writes on every request (opening a one-time secret deletes
  it), so it always talks to the primary.
* **Failover:** Hush follows the new primary that Sentinel announces, without a restart. A
  command a demoted primary refuses (`READONLY`, also `MASTERDOWN`, `LOADING`, `EXECABORT`) ran
  nothing and is retried briefly on the new primary; a request whose connection drops mid-flight
  answers 503 (`outcome_unknown` for a one-time open). `/healthz` and `-health-check` ping the
  current primary.
* **Replication is asynchronous:** writes the old primary acknowledged but had not replicated
  are lost in a failover. A just-created secret can then be missing, and a one-time secret
  opened just before the failover can be opened again. `min-replicas-to-write 1` and
  `min-replicas-max-lag` on the data nodes limit how long an isolated primary accepts writes.
  Redis Cluster is not supported.

### File storage (`files:`)

Encrypted files go to `files.dir` (`driver: disk`) or to `files.s3.bucket` under
`files.s3.prefix` (`driver: s3`). File and object names reveal no secret IDs: a file is stored
as `f.<64 hex characters>`, an HMAC-SHA256 of its ID under a random naming key. Anyone who can
merely list the directory or the bucket (a backup tool, S3 access logs, a broad `ListBucket`
policy) learns nothing that opens or burns a secret.

- **The naming key lives in the database** (generated on first start, shared by all instances
  on one Redis/Valkey, no config key). Back up the database and the files together: restoring
  the files without the database leaves them unusable, as before (the records were needed
  anyway). With `database.driver: memory` the key, like every record, lasts one process.
- **Each file carries its secret's expiry:** the modification time on disk, the
  `X-Amz-Meta-Hush-Expires` metadata in S3. Don't "touch" or rewrite files in `files.dir`, and
  keep user metadata when copying objects.
- **Files are deleted with their secret:** when it is opened (one-time), revoked, cancelled or
  expires (the record sweep, every 30 s), one delete per file. This always runs.
- **The file sweep** (`files.sweep`, default `true`; at startup, then every
  `files.sweep_interval`, default `1h`, range 1m to 24h) removes leftovers: files whose expiry
  passed more than an hour ago (a delete that failed during an outage, a crash mid-upload), and
  abandoned partial uploads. An object without readable expiry metadata is deleted once older
  than `limits.max_expiry` plus an hour. Lowering `max_expiry` never deletes live files. In S3
  the sweep lists the bucket prefix and sends one HEAD request per object, which costs money on
  large buckets: turn it off there (`files.sweep: false`) and let an
  [S3 lifecycle rule](#s3-lifecycle-rules) remove leftovers. With the disk driver, turning it off
  logs a startup warning: nothing else removes leftover files.
- **Upgrading:** files stored by older versions under their secret ID stay readable. The file
  sweep moves them to their keyed name (at most 10 000 per run; a rename on disk, a server-side
  copy plus delete in S3) and deletes those whose secret is gone. One log line per run reports
  counts only (`blob maintenance migrated=…`). Running several instances during the upgrade is
  safe. With `files.sweep: false` nothing is migrated (reads still fall back to the old name).

#### S3 lifecycle rules

Lifecycle rules expire objects by age, not by their `X-Amz-Meta-Hush-Expires` metadata. A file
is stored after its secret was created, so while the secret lives the object is never older than
`limits.max_expiry`. Expire objects under `files.s3.prefix` after **`limits.max_expiry` plus one
hour, rounded up to whole days**: 31 days for the default `max_expiry: 30d`, 8 days for `7d`.
Hush logs the number at startup when `files.sweep` is off (`expire_after_days=31`). A shorter
rule deletes the files of live secrets. If you lower `max_expiry`, keep the old rule until the
older secrets have expired.

```json
{
  "Rules": [{
    "ID": "hush-leftovers",
    "Filter": { "Prefix": "files/" },
    "Status": "Enabled",
    "Expiration": { "Days": 31 },
    "AbortIncompleteMultipartUpload": { "DaysAfterInitiation": 1 }
  }]
}
```

```bash
aws s3api put-bucket-lifecycle-configuration --bucket acme-hush-files \
  --lifecycle-configuration file://lifecycle.json
```

Unlike Yopass, where turning off the cleanup leaves every expired file to the rule, Hush still
deletes each file when its secret expires, so the rule only catches leftovers.

### Behind Varnish or a CDN

Hush sets explicit caching headers on every response, so a shared cache can store
everything that is safe to store and nothing else:

| Path | Cache policy |
|---|---|
| `/assets/*` | `public, max-age=31536000, immutable` (file names are content hashes) |
| `/`, `/index.html`, `/receipt`, `/request`, `/dashboard`, `/receipts`, `/help` (the ID-free pages) | `http.html_cache_control`, default `no-cache`: stored, revalidated by ETag (304). With `http.html_cdn_max_age: 5m` the edge may serve it for 5 minutes without asking (`CDN-Cache-Control`, `Surrogate-Control`); after a deploy, purge or wait that long. With accounts (`auth.enabled`), `private, no-cache` instead (see below). |
| `/s/…`, `/r/…`, `/inbox/…`, any other path (it may carry an ID) | `private, no-cache` (`no-store` if `html_cache_control` has it), plus `CDN-Cache-Control: no-store` and `Surrogate-Control: no-store`, always (see below) |
| `/favicon.svg`, the app icons, `/manifest.webmanifest`, `/sw.js`, `/offline.html` | `public, no-cache` |
| `/branding/*` | `immutable` for the `?v=<hash>` URLs Hush emits, else `public, no-cache` (or `theme.assets_max_age`) |
| `/api/*`, `/auth/*`, `/livez`, `/healthz`, `/readyz`, any error or redirect | `no-store` (API: `no-store, no-transform`, so no edge recompresses API JSON) |

**Secret and request IDs never reach a shared cache.** Every response whose path may carry
an ID (`/s/<id>`, `/r/<id>`, `/inbox/<id>`, `/api/secrets/<id>`, …) is `private` or
`no-store`, with `CDN-Cache-Control: no-store` and `Surrogate-Control: no-store` for edges
that ignore `Cache-Control`. That holds for 200s, 304s, redirects (the `frontend_url` 302)
and errors, whatever `http.html_cache_control` and `http.html_cdn_max_age` say: those apply
only to the ID-free pages above. The list is an allowlist: a path that isn't on it counts as
carrying an ID. A cache entry is keyed by the URL, so an ID would otherwise end up in the
edge's cache keys, purge APIs and logs.

**A response that depends on the request is never shared-cacheable.** Only `Accept-Encoding`
varies a cacheable response (`Vary: Accept-Encoding`). Every header the UI and the CLI add
(`X-Hush-Client`, `X-Upload-Token`, `X-Download-Token`, `X-Receipt-Token`, `X-Request-Token`,
`X-Reply-Token`, `X-Request-ID`, `Authorization`) goes to `/api/` only, which is `no-store`.
With accounts, a page depends on the session cookie: the server prerenders the signed-in top
bar and embeds the visitor's `/api/config` (see [Fast first paint](#fast-first-paint)). Those
pages are therefore `private, no-cache` (`no-store` stays `no-store`), with `Vary: Cookie` for the browser's
cache and `CDN-Cache-Control: no-store` and `Surrogate-Control: no-store` for edges, which
often ignore `Vary`. `http.html_cdn_max_age` and a shared `http.html_cache_control` then don't
apply to pages, and Hush warns at startup if they are set.

`http.html_cache_control` takes the directives `public`, `private`, `no-cache`, `no-store`,
`max-age=N`, `s-maxage=N`, `stale-while-revalidate=N`, `stale-if-error=N`,
`must-revalidate`, `proxy-revalidate` and `no-transform`. Contradictions (`no-store` with
`max-age`, `public` with `private`) and `immutable` are refused at startup. Examples:
`public, max-age=60, stale-while-revalidate=300`, or `no-store`. A value that lets browsers
or an edge reuse the shell without asking (`max-age`, `stale-while-revalidate`, `s-maxage`,
or `html_cdn_max_age`) needs `http.assets_url`, and Hush warns at startup without it: a
reused shell names asset files that, during a rolling update, the instance it reaches may
not have (see [Zero-downtime updates and asset hosting](#zero-downtime-updates-and-asset-hosting)).

* The CDN must send the client address (`X-Forwarded-For`, or its own header via
  `client_ip.header`, see [Behind a reverse proxy](#behind-a-reverse-proxy)) and
  `X-Forwarded-Proto`, and be listed in `trusted_proxies`.
* Never cache `/api`, `/auth`, `/livez`, `/healthz` or `/readyz`, whatever your CDN's defaults.
* Honour `CDN-Cache-Control`/`Surrogate-Control: no-store` and `private`, or at least never
  override them for paths other than the ID-free pages and `/assets/`. Keep the full path in
  the cache key, and don't let cache-key normalisation move an ID somewhere else (a query
  parameter, a header, a log field). Outside paths, an ID only appears in `/auth/login`'s
  `next` parameter, which is `no-store` like all of `/auth/`.
* During rolling deploys keep old hashed assets reachable: set `http.assets_url` (see
  [Zero-downtime updates and asset hosting](#zero-downtime-updates-and-asset-hosting)), or
  rely on the CDN's copy. An old instance answers a new asset with an uncacheable 404.
* Varnish's builtin VCL passes every request carrying `Cookie` or `Authorization`, so
  signed-in users would bypass the cache for assets. Strip them only for static paths:

```vcl
sub vcl_recv {
    if (req.url ~ "^/(assets/|favicon|branding/)") {
        unset req.http.Cookie;
        unset req.http.Authorization;
    }
    # /api and /auth are left untouched (and are no-store anyway).
}
```

### Zero-downtime updates and asset hosting

The web UI is one content-hashed JS and one CSS file under `/assets/`, embedded in the
binary. During a rolling update, old and new instances answer side by side behind the load
balancer. A page from one release then asks an instance of the other for files it doesn't
have: a 404 and a blank page.

**The fix: an asset origin that keeps every release's files.** Set `http.assets_url`
(env `HUSH_HTTP_ASSETS_URL`, Helm `assetsUrl`) to a base URL such as
`https://static.example.com/hush`: https (http only for loopback), an optional path, no query
or fragment. Hush then:

- rewrites `index.html` at startup so that every script, stylesheet and modulepreload tag
  loads `<assets_url>/assets/<file>` with `crossorigin="anonymous"`;
- adds the asset origin to `script-src`, `style-src` and `connect-src` in its CSP, and nowhere
  else (`connect-src`: the app fetches the passphrase word list, `assets/wordlist-<hash>.txt`,
  from there as data, a CORS request with integrity);
- keeps serving `/assets/` itself, so pages from instances without `assets_url` (the release
  before you set it, say) still work.

`assets_url` is refused together with `frontend_url`: Hush serves no pages then, and the
separately hosted UI serves its own assets (see [Hosting the UI separately](#hosting-the-ui-separately)).

**Deploy order, for every release:**

1. **Export:**
   `mkdir -p out && docker run --rm --user "$(id -u):$(id -g)" --read-only --network none -v "$PWD/out:/out" ghcr.io/hbtgmbh/hush:<version> -export-assets /out`
   writes `out/assets/*` (the exact embedded bytes, plus `.gz` siblings for nginx
   `gzip_static`) and `out/manifest.json` (each file's `sha384`, the version and the build
   ID). The image has no shell, so the binary writes into the mounted directory itself,
   before loading any config or sandbox. It runs as your user (the files are yours to sync
   and clean up), without network and with a read-only root file system. A file that already exists with the same name and
   the same bytes is fine. The same name with other bytes is an error (hashed names are
   immutable). Any problem exits non-zero.
2. **Sync** the files to the asset origin, adding only: never delete or overwrite.
3. **Roll out** the new release.

[`examples/asset-origin`](examples/asset-origin) has an nginx config for a private S3/MinIO
bucket (and one for a plain directory) and the CI script (`sync.sh`).

**Security: the asset origin is trusted for availability, not integrity.** Every script and
stylesheet tag in `index.html` carries `integrity="sha384-…"` (Subresource Integrity, also
without `assets_url`), computed at startup from the embedded bytes. `index.html` always comes
from Hush, so a compromised bucket, CDN or proxy can't change those hashes. A modified file
is refused by the browser, and the worst it can do is break the page. Hush also sends
`Integrity-Policy: blocked-destinations=(script)` with its pages, so browsers that support
it (Chromium 138+, Firefox 145+) refuse any script without integrity metadata instead of
running it. The older CSP `require-sri-for` directive was never widely shipped and has been
removed from the spec, so Hush doesn't send it.

**Retention:** keep old releases' files. A tab opened before the update keeps running the old
code until it reloads. Delete files only when no release from the last few months lists them
in its manifest, or never: they are small.

**Open tabs and API changes:** every API response carries `X-Hush-Build`, an opaque ID of the
UI bundle the instance embeds (also `build` in `/api/config` and `<meta name="hush-build">` in
the page; the build writes the same tag into `web/dist/index.html`, so a separately hosted UI
has it too). An open tab compares it with its own build. Once the same new ID has answered three
times over at least a minute (a rolling update answers from both versions), the tab loads the
next page without a secret or request ID in its URL in full, or offers "Update available —
Reload". It never reloads while a revealed secret, a transfer or unsaved input is on the page,
and at most once per build. API changes are additive, and old fields stay for at least one minor release
(see [CONTRIBUTING](CONTRIBUTING.md#api-compatibility)), so old tabs keep working until then.

**Caching the HTML shell:** with `assets_url` set, browsers and edges may also keep the shell
itself for a while (`http.html_cache_control`, `http.html_cdn_max_age`, see
[Behind Varnish or a CDN](#behind-varnish-or-a-cdn)). Without it, Hush warns at startup.

### Security headers

Every response carries `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`,
`Referrer-Policy: no-referrer`, `Cross-Origin-Opener-Policy: same-origin`,
`Cross-Origin-Resource-Policy: same-origin`, `Cross-Origin-Embedder-Policy`,
`Origin-Agent-Cluster`, `X-Permitted-Cross-Domain-Policies: none`,
`X-DNS-Prefetch-Control: off`, a `Permissions-Policy` denying everything but
`clipboard-write`, a strict Content-Security-Policy (no `'unsafe-inline'`: the one inline script and
stylesheet of a page are allowed by their hashes; Trusted Types with one policy, which only
registers the service worker; non-HTML responses get
`default-src 'none'; sandbox`) and, on HTTPS, HSTS (`http.hsts_*`). Pages also
carry `Integrity-Policy: blocked-destinations=(script)`, and every bundle tag has Subresource
Integrity (see [Zero-downtime updates and asset hosting](#zero-downtime-updates-and-asset-hosting)). Details in
[DESIGN §2.9](docs/DESIGN.md). Errors net/http writes before Hush sees the request (400 for a
malformed request, 431 for oversized headers) can't carry them.

`http.csp_report_uri` adds the CSP reporting directives only to pages and API paths without an
ID. A violation report includes the page URL, and on `/s/<id>`, `/r/<id>`, `/inbox/<id>` or
`/api/…/<id>` that ID is enough to open or answer something, so those pages (and unknown paths)
never ask the browser to send reports.

### Fast first paint

Each page's first view (the top bar and the page heading) is in the HTML Hush serves, so it is
on screen as soon as the HTML arrives, before the bundle has loaded. The UI build renders it
with the app's own components for every route and language (`web/dist/prerender.json`). Hush
completes it for its config at startup, and for a signed-in visitor per request. A small inline
boot script applies the visitor's language and light/dark choice before the first paint. The
page also carries the bundle's stylesheet inline and the visitor's `/api/config`, so the app
renders as soon as its bundle runs, drawing the same view over the prerendered one, with
nothing moving (CLS 0). On a throttled phone profile (Slow 4G, 4× CPU) the largest paint comes
about 100 ms after the HTML. Signed-out pages are computed once at startup, and a separately
hosted UI keeps its plain `index.html`.

### Install as an app

Hush can be installed as an app: Chrome and Edge offer it, as do "Add to Home Screen" on Android
and iOS. It then opens in its own window, with its icon and the theme's color. The manifest
(`/manifest.webmanifest`) takes the name, colors and icon from `theme`. With
`theme.favicon_url`, that URL is the app's icon: give an SVG, or a PNG of at least 512 px.

A service worker (`/sw.js`) keeps a copy of the UI build's files and of an offline page, and
nothing else. Pages still come from the server, each requested once. Only when there is no
connection does the offline page answer, and its "Try again" button reloads the link, key
included. API calls and anything a visitor typed, created or opened never go into its cache.
Each new UI build replaces the worker and deletes the previous build's copies. Only pages that
Hush serves register it: the pages' CSP allows exactly one Trusted Types policy, `hush-sw`,
which accepts `/sw.js` and nothing else. A separately hosted UI doesn't register it. Details in
[DESIGN §2.13](docs/DESIGN.md).

### Hosting the UI separately

By default Hush serves its web UI itself. To host the UI elsewhere (a static host or CDN) and
keep Hush as the API, set `frontend_url` to the UI's origin:

```yaml
public_url: https://api.example.com      # this server (the API); required
frontend_url: https://ui.example.com     # where the UI is hosted
http:
  cors:
    allowed_origins: []                  # more first-party origins, if any (never "*")
```

- **CORS:** `frontend_url`'s origin and every `http.cors.allowed_origins` entry may call
  `/api/` and `/auth/` with credentials: Hush answers their preflights and echoes the exact
  origin (`Access-Control-Allow-Origin: <origin>`, `Access-Control-Allow-Credentials: true`,
  `Vary: Origin`). Only the methods and headers the UI uses are allowed; `Retry-After`,
  `X-Request-ID` and `X-Hush-Revocation` are exposed. `*`, `null` and plain `http://` origins
  (except localhost) are refused at startup. Requests from any other origin get no CORS headers
  and, as before, are treated as anonymous.
- **Cookies:** keep the UI on the **same site** as the API (`ui.example.com` and
  `api.example.com`: same registrable domain and scheme). The session cookie then stays
  `SameSite=Lax`. A cross-site UI (`ui.example.org`) needs `SameSite=None; Secure` cookies:
  Hush switches to them, requires an https `public_url` and logs a warning. Safari and Firefox
  block or partition such third-party cookies by default, so signing in from a cross-site UI
  only works in browsers that allow them; anonymous use works everywhere.
- **Sign-in and sign-out** return to `frontend_url` (`next` is still limited to a path), and
  `auth.logout_redirect` sends `post_logout_redirect_uri=<frontend_url>/`: register that at your
  identity provider. The OIDC callback stays `<public_url>/auth/callback`.
- **Links:** share links (`/api/config` `linksUrl`, used by the UI and `hush-cli`) and the links
  in notification mails point to `frontend_url` (`links_url` still wins for share links).
  Webhooks carry no links.
- **The embedded UI redirects:** every page on `public_url` answers `302` to the same path on
  `frontend_url`. Browsers keep the `#key` part, so share links created before the move still
  open. No HTML page runs on the API's origin, where the session cookie lives.
- **`/api/config`** tells the UI `apiUrl` (= `public_url`) and gives `auth.loginUrl`,
  `auth.logoutUrl`, `logoUrl`, `theme.customCss` and `theme.faviconUrl` as absolute URLs on the
  API. `/branding/` files are served with `Cross-Origin-Resource-Policy: same-site` (or
  `cross-origin` for a cross-site UI) so the UI can load them; API responses keep
  `same-origin`, which doesn't affect CORS requests.
- **The static host** serves the built `web/dist` and a `config.json` next to `index.html`:

  ```json
  { "apiUrl": "https://api.example.com" }
  ```

  The UI reads it at startup (`cache: "no-store"`), so one build works on any host.
  `apiUrl` must be an https origin (http only for `localhost`, `127.0.0.0/8` and `[::1]`)
  without a path, query or fragment, like `public_url`; anything else stops the UI with "This
  site isn't set up correctly" rather than calling somewhere unexpected. Without `apiUrl` (the
  built `config.json` says `null`, which is what Hush's embedded UI serves) or without the file
  (404), the UI calls its own origin as before. The UI then makes every API and sign-in call
  against `apiUrl` with credentials, downloads files only from that origin, follows the
  `redirect` that sign-out returns, and applies the app name, favicon, theme color, logo and
  custom CSS from `/api/config` itself (the first render waits briefly for the custom CSS, so
  nothing flashes or shifts). Requests carry no `Referer` (`no-referrer`), and the `#key` part
  of a link never leaves the browser, exactly as with the embedded UI.
- **Security headers:** send the embedded UI's headers yourself, on every response including
  errors (404s), with the API added where the UI loads from it:

  ```text
  Content-Security-Policy: default-src 'self'; script-src 'self'; style-src 'self' https://api.example.com;
    img-src 'self' data: blob: https://api.example.com; connect-src 'self' https://api.example.com;
    font-src 'self' https://api.example.com; object-src 'none'; base-uri 'none'; form-action 'self';
    frame-ancestors 'none'; require-trusted-types-for 'script'; trusted-types 'none'; upgrade-insecure-requests
  Referrer-Policy: no-referrer
  X-Content-Type-Options: nosniff
  X-Frame-Options: DENY
  Cross-Origin-Opener-Policy: same-origin
  Cross-Origin-Embedder-Policy: require-corp
  Cross-Origin-Resource-Policy: same-origin
  Strict-Transport-Security: max-age=63072000
  ```

  (one line in practice; plus `Origin-Agent-Cluster: ?1` and the `Permissions-Policy` from the
  examples). The app needs no inline scripts or styles, `eval`, WebAssembly or workers, and runs
  under Trusted Types with no policy (it registers its service worker only on pages Hush serves). `style-src`, `img-src` and `font-src` name the API for the
  custom CSS, logo, favicon and any fonts or images that CSS loads from `/branding/` (Hush
  serves them with a CORP header that allows this; a logo or favicon on a third host must send
  `Cross-Origin-Resource-Policy: cross-origin` because of `require-corp`). `form-action 'self'`
  is enough: the UI submits no forms (sign-in is a link, sign-out a `fetch`); your identity
  provider's pages have their own policy. `connect-src` must name the API.
- **Caching:** the path of `/s/<id>`, `/r/<id>` and `/inbox/<id>` carries a secret's or
  request's ID, which must never land in a shared cache or CDN. Default deny: send
  `Cache-Control: private, no-cache`, `CDN-Cache-Control: no-store` and
  `Surrogate-Control: no-store` for every path except the ID-free pages (`/`, `/index.html`,
  `/receipt`, `/request`, `/dashboard`, `/receipts`, `/help`: `Cache-Control: no-cache`), the
  hashed assets (`public, max-age=31536000, immutable`, only for a 200 or 304 of a flat file
  name `/assets/<name>` as requested, so no encoded `..` can smuggle an ID into a shared cache)
  and `config.json` (`no-store`). Serve `index.html` for every other path (the app's routes),
  but a real 404 for a missing asset, with `no-store`.
- **Integrity and deployments:** the built `index.html` carries Subresource Integrity
  (`integrity="sha384-…"`) for its script and stylesheet, so the browser rejects an asset that
  doesn't match the HTML it was deployed with. Deploy append-only: upload the new
  `assets/` files next to the old ones and replace `index.html` last, and keep earlier
  releases' assets (a cached or open `index.html` still names them) for at least as long as
  the HTML may be cached.
- **Examples:** [`examples/static-ui/`](examples/static-ui/) has a `Caddyfile` and an
  `nginx.conf` with these headers, the caching rules, the SPA fallback and a `config.json`. The
  e2e suite runs the built UI under the same policy and caching rules
  (`web/e2e/static-ui.mjs`), and a unit test checks the examples' routing rules against the
  server's list of ID-free pages.
- **Limits:** a cross-site UI needs the browser to send the API's `SameSite=None` cookie on the
  UI's requests (the e2e suite checks this in Chrome; Safari and Firefox block or partition such
  cookies by default, so sign-in won't stick there). The mock identity provider (`auth.mock`)
  works with a separate UI: its sign-in page's `form-action` also allows `frontend_url`'s
  origin (Chrome applies it to the redirects after the form), and it registers `public_url/`
  and `frontend_url/` as post-logout URIs. At a real identity provider, register
  `<frontend_url>/` yourself (see above).

### Webhooks

Webhooks receive `secret.created`, `secret.viewed`, `secret.deleted` (with `reason`
burned, revoked or expired), `request.created`, `request.fulfilled`, `request.cancelled`,
`request.expired` and `request.reopened` (a file reply that never finished uploading).

```http
POST /your-endpoint
Hush-Webhook-Id: evt_…
Hush-Webhook-Timestamp: 1767225600
Hush-Webhook-Signature: v1=<hex HMAC-SHA256(secret, id + "." + timestamp + "." + body)>

{"id":"evt_…","type":"secret.viewed","createdAt":"…","data":{"secretFingerprint":"3f2a9c01b7de","actor":"anonymous","oneTime":true,"hasFile":false}}
```

To verify a delivery, compare the signature in constant time and reject timestamps
older than about 5 minutes. Go services can call `webhook.Verify`. Node example:

```js
const expected = "v1=" + crypto.createHmac("sha256", secret).update(`${id}.${ts}.${rawBody}`).digest("hex");
const ok = crypto.timingSafeEqual(Buffer.from(expected), Buffer.from(sigHeader));
```

Failed deliveries are retried after 1 s, 5 s, 30 s and 2 min. The queue is in memory,
so pending retries are lost on restart. `webhooks[].url` must not contain `user:password@`.
The operational log never shows a webhook's URL (Slack, Discord and Teams keep their secret in
the path): it names the hook by `webhooks[].name` (default `webhook-<index>`) and
`scheme://host`, and reports failures as one summary line per hook per minute.

### Audit log

```json
{"v":1,"time":"2026-12-05T12:43:01Z","event":"secret.viewed","actor":"anonymous","ip":"203.0.113.7","userAgent":"…","secretFingerprint":"3f2a9c01b7de","details":{"oneTime":true,"hasFile":false}}
```

Each line has `v` (schema version, now 1: bumped only when a field is renamed, removed or
changes meaning), `time` (UTC), `event`, `actor` (email, `service:<token>`, `anonymous` or
`system`), `ip`, `userAgent`, `secretFingerprint` / `requestFingerprint` (`hex(SHA-256(id))[:12]`)
and `details`. Besides the webhook events above, the audit log has `secret.file_uploaded`,
`receipt.viewed`, `request.key_replaced`, `secret.code_requested` / `code_verified` /
`code_failed` / `code_locked`, `auth.login` / `login_denied` / `logout`, `access.denied` and
`audit.suppressed` (denials over the per-client limit, counted per minute). Full schema in
[DESIGN §5](docs/DESIGN.md#5-events-audit-log--webhooks--metrics).

Set `audit.log_ip: false` to leave IP addresses out. Operational logs go to stderr and
are kept separate from the audit stream. Secret and request IDs appear only as
fingerprints in the audit log, webhooks, operational logs and metrics. A file output is
created (or tightened) with mode 0600 and rotates at `audit.max_size_mb` (100) keeping
`audit.max_backups` (5) old files.

## Security model

- **The server never sees plaintext or keys.** A database dump exposes only ciphertext,
  sizes, timestamps and creator emails. The full wire format is in
  [`docs/DESIGN.md`](docs/DESIGN.md).
- **Password-protected secrets** need both the link and the password. Wrong passwords are
  retried locally against the ciphertext already fetched, so a typo doesn't burn a
  one-time secret.
- **Bearer tokens** (upload, download, receipt and request-manage tokens) are random
  160-bit values sent in headers, never in URLs. The server stores only their SHA-256,
  except for the multi-view download token, which guards nothing the record doesn't
  already hold. Every file download needs the token from an `open`, so every download
  is counted.
- **File and object names reveal no IDs.** Stored files are named by a keyed HMAC of the
  secret ID, so read access to a directory listing, a bucket listing or S3 access logs can't
  burn anything. The naming key is kept in the database; restoring files without the
  database leaves them unusable, as before. See [File storage](#file-storage-files).
- **CSRF protection:** every state-changing API call must carry `X-Hush-Client`. CORS is off
  unless a [separately hosted UI](#hosting-the-ui-separately) is configured, and then only its
  exact origins pass a preflight; requests from any other origin are refused or treated as
  anonymous (their cookies are ignored).
- **Headers:** a strict CSP (`script-src 'self'`), `Referrer-Policy: no-referrer`,
  `frame-ancestors 'none'`, and HSTS when `public_url` is https.
- **Keys don't stay in browser history.** Decryption keys, receipt tokens and request
  fingerprints are removed from the address bar and history as soon as the page reads
  them. A per-tab `sessionStorage` copy keeps reloads working until the tab is closed.
- **Revealed secrets are hidden when you leave the page.** On `pagehide` the plaintext (a file's
  name and note too) is removed from the page, so going back to it, from the back/forward
  cache, shows *Show secret again* instead. That button redisplays it from the tab's memory,
  with no request: a one-time secret isn't lost while the tab is open.
- **Request private keys live in `localStorage` only**, as in Yopass. That's a
  client-side trust boundary: anyone with access to the browser profile, or script running
  on the origin, can read them. They never appear in a URL. Use *Export key* to move a
  request to another browser, and *Forget* once you're done.
- **A tampered database can't redirect request replies.** The responder's link carries a
  fingerprint of your public key, and the responder's browser refuses to encrypt to any
  other key. The request ID is mixed into the key derivation. Responders are warned when
  the requester didn't sign in.
- **Only the request link can answer a request, not its ID.** IDs can turn up in proxy logs or
  a `Referer`; the link's fragment can't. The responder proves it holds the link with a reply
  token derived from the key in the fragment (sent as `X-Reply-Token`; the server keeps only
  its SHA-256), and without it the server answers as if the request didn't exist. Each reply
  also carries a MAC under a key from the link, which the inbox and `hush-cli request fetch`
  check: a reply the server swapped in, or one sent past the token check, is refused as "can't
  be verified". See [DESIGN §1.4](docs/DESIGN.md#14-secret-requests--hybrid-post-quantum-key-exchange-p-256-ecdh--ml-kem-768).
- **The mock identity provider only runs on loopback.** It's refused unless `addr` (and
  `public_url`, if set) is a loopback address. It only redirects to its own callback.
- **Hardening:**
  - Per-request read and write deadlines (progress-based for file transfers).
  - 16 KiB header limit.
  - Config `${VARS}` are expanded inside parsed values, so they can't inject YAML.
  - Unknown config keys are rejected.
  - Orphaned files and abandoned partial uploads are swept hourly (`files.sweep_interval`).
  - `/metrics` is off by default.
  - A [process sandbox](#process-sandbox) on Linux.

What it doesn't protect against, as Yopass also documents:
- **A compromised server or CDN can serve malicious JavaScript** that reads keys from the
  page. This is the limit of every browser-based E2E tool. Serve the app from a host you
  control, keep the CSP intact, and treat the server as part of the trusted base for the
  web UI.
- **Anyone who holds the full link can read the secret.** One-time links limit this, and
  read receipts show it happened.
- **Ciphertext length reveals the approximate plaintext length.**
- **Secret and request IDs never appear in operator outputs.** The audit log, webhooks,
  operational logs, metrics and CSP reports carry fingerprints only (or nothing), so someone
  who can read those can't burn or answer anything.

### Process sandbox

Once its config is loaded and its listeners are bound, and before it serves anything, the
server restricts itself on Linux. Neither layer can be undone by the process. Container
seccomp profiles (Docker, Kubernetes `RuntimeDefault`) can't deny `execve`: the runtime
needs it to start the container's process. So Hush adds this itself, also on bare metal.

- **seccomp:** `execve` and `execveat` fail with `EPERM` for every thread. So do `listen`
  (Hush's listeners already listen; Landlock checks only `bind`, and `listen` on an unbound
  socket binds it to a random port), Multipath TCP sockets (`socket`/`socketpair` with
  `IPPROTO_MPTCP`: Landlock's TCP rules don't cover MPTCP), `io_uring_setup` (io_uring can
  create sockets out of seccomp's sight), and all syscalls made through another ABI (i386
  `int 0x80`, x32 on amd64, AArch32 on arm64). Everything else is allowed. Hush's own
  listeners are plain TCP.
- **Landlock** (best effort):
  - File access is limited to what the configuration needs: read-write for the SQLite
    database's directory, `files.dir` and the audit log's directory (symlinks resolved);
    read-only for `theme.assets_dir`, CA certificates, the resolver files in `/etc` (and the
    directory a symlinked `/etc/resolv.conf` points into, such as `/run/systemd/resolve`),
    and `/proc/self` plus `/proc/stat` when metrics are on. The config file is read only at
    startup and gets no rule. Keep `database.path` in a directory of its own: its whole
    directory is writable (a relative path or one directly under `/` logs a warning).
  - `audit.output: /dev/stdout` (or `/dev/stderr`) writes to the stream, whatever it is
    (pipe, socket, file); a pipe or device as the audit output gets no rule and is never
    rotated.
  - No file may be executed.
  - TCP `bind` is limited to the configured listen ports.
  - No signals or abstract unix socket connections leave the sandbox.

  The exact rules are in [DESIGN §2.6.1](docs/DESIGN.md#261-process-sandbox).

What it prevents: an attacker who gets code execution inside Hush (a bug in Hush or a
dependency) can't run a program they dropped into the writable `/data` or into memory, and
can't read or write files outside that list (other volumes, mounted host paths). They can't
open a new listener (seccomp), and on ABI 4+ can't bind other TCP ports. What it doesn't prevent: anything Hush itself may do.
That includes reading the database and files, outbound connections (OIDC, SMTP, webhooks,
Redis and S3 are operator-chosen, so `connect` stays open), and UDP. Treat it as one layer
next to the read-only, non-root, no-capabilities container and a NetworkPolicy.

Landlock needs `CONFIG_SECURITY_LANDLOCK` and `landlock` in the active LSM list (most
distribution kernels; check `cat /sys/kernel/security/lsm`). Each ABI level adds
restrictions, and Hush uses whatever the kernel offers:

| ABI | Kernel | Adds |
|---|---|---|
| 1 | 5.13 | file system rules (incl. execute) |
| 2 | 5.19 | renames/links across directories (Hush grants none) |
| 3 | 6.2 | truncation |
| 4 | 6.7 | TCP `bind`/`connect` (Hush restricts `bind`) |
| 5 | 6.10 | `ioctl` on devices |
| 6 | 6.12 | scoping of signals and abstract unix sockets |
| 7+ | 6.15+ | audit-log controls and further rights (not needed by Hush) |

ABI 6 counts only when the kernel also reports the fix for the signal-scoping erratum;
otherwise Hush (via go-landlock) uses ABI 5. Distribution kernels may backport features.
Without Landlock, or without seccomp, the server logs a warning and starts anyway. That
includes a container runtime whose seccomp profile still blocks the `landlock_*` syscalls
(older Docker and containerd default profiles). The
startup line shows what is active, for example
`level=INFO msg="hush listening" … sandbox=landlock:v6+seccomp` (`sandbox=seccomp` without
Landlock, `sandbox=off` with both layers disabled or on macOS and Windows, where the sandbox
is a no-op). A line before it, `sandbox: Landlock enforced`, lists the enforced ABI, the
kernel's ABI and every path and port granted. `hush -health-check` runs as a separate,
short-lived process and is not sandboxed.

If a feature fails with `permission denied` on Linux, that is a path Hush opens that isn't
on the list: set `security.landlock: false` to confirm, and please report it.

A rule belongs to the file it was granted on. On bare metal, a tool that replaces
`/etc/resolv.conf` or `/etc/hosts` itself by rename (rather than a symlink target) takes the
new file out of the rule until Hush restarts; Go then falls back to `127.0.0.1:53`. In
containers these files are bind mounts and are never replaced that way.

## Command-line client

```sh
go install github.com/HBTGmbH/hush/cmd/hush-cli@latest   # or a release binary, or: go build -o hush-cli ./cmd/hush-cli

echo -n 's3cret' | hush-cli send --url https://hush.example.com            # one-time, server's default expiry
hush-cli send --url https://hush.example.com --file report.pdf --expiration 1d --one-time=false
HUSH_PASSWORD='pw' hush-cli send --url https://hush.example.com < secret.txt
hush-cli send --url https://hush.example.com --separate-key < secret.txt   # link and key on separate lines
hush-cli open 'https://hush.example.com/s/<id>#<key>'                      # text → stdout, files → original name
hush-cli open 'https://hush.example.com/s/<id>' --key <key> -o out.bin
pbpaste | hush-cli open -                                                   # link from stdin: keeps the key out of ps/history
hush-cli send --file report.pdf --note-file note.txt                       # or --note-file - (note on stdin)
hush-cli send --generate                                                   # share a new random password (shown once on stderr)
hush-cli send --generate --passphrase --words 7 --separator space          # or a passphrase
hush-cli request create --label-file label.txt --key-out req.json          # ask someone for a secret (see below)
```

- **Settings** can live in `$XDG_CONFIG_HOME/hush/config.yaml` when `XDG_CONFIG_HOME` is
  set, else `~/.config/hush/config.yaml` (`url`, `api`, `api-token`,
  `expiration`, `one-time`) or in `HUSH_URL`, `HUSH_API`, `HUSH_API_TOKEN`,
  `HUSH_EXPIRATION` and `HUSH_ONE_TIME`. Flags override the environment, which overrides
  the file.
- **API tokens** from `HUSH_API_TOKEN` or the config file are only sent to the configured
  server (`HUSH_API`/`HUSH_URL` or the config file), never to whatever `--url` or a link
  points at. An explicit `--api-token` goes where you send it, with a warning if that is
  not the configured server.
- **Keep secrets off the command line:** arguments are visible to other local users (`ps`)
  and end up in shell history, so the CLI warns about `--api-token`, `--key`, `--label`,
  `--note` and links passed as arguments with their key (`open LINK#KEY`, `respond
  LINK`). Use `HUSH_API_TOKEN` or the config file for tokens, `open -` / `respond -` (the
  link on the first line of stdin; with `--password-stdin` the password goes on the second
  line) or `HUSH_LINK` for links, and `--note-file` (`--note-file -` reads the note from
  stdin) / `--label-file` for notes and labels.
- **Passwords:** `open` takes the password from `--password-stdin`, `HUSH_PASSWORD` or, on a
  terminal, a prompt. The opened secret stays in memory, so after a wrong password a
  terminal asks again (up to 5 tries in all, as the web app lets you retry), also when
  `HUSH_PASSWORD` was wrong; an empty answer gives up. Without a terminal, or after a wrong
  `--password-stdin` (stdin is used up), it exits at once and says that a one-time secret is
  now destroyed. If the envelope needs a password the status lookup did not report, the
  password is read (or asked for) after opening.
- **Saving files:** a file is saved under the sender's name, made safe (no paths, no
  leading dots or dashes, no Windows device names, no control, bidi or invisible
  characters). That name never replaces an existing file: `name (1).ext` is used instead.
  `--force` applies only to an explicit `-o`. If a decrypted file can't be saved, it is
  kept as `hush-<id>.part` and the CLI tells you where, because a one-time secret can't be
  opened twice. `-o -` writes a file's raw bytes to stdout only when it is a pipe or a
  file, never to a terminal (`open` refuses before opening; if the server hid that the
  secret is a file, it is saved under its name instead).
- **Servers that hide secret status** (`policy.prefetch_secret: false`): `open` skips the
  status lookup, prints a note that opening may destroy a one-time secret, and opens it
  directly. It learns whether a password is needed from the envelope and only then reads
  it, from `--password-stdin`, `HUSH_PASSWORD` or a prompt on a terminal. Without one, the
  secret has already been opened, so scripts should pass `--require-password` to fail
  before opening when no password source is given. A read-only working directory does not
  stop it: text goes to stdout, and a file (only known after opening) is saved in a new
  private directory (0700) in the OS temp directory, whose path the CLI prints.
- **Untrusted text:** notes, file names and server messages are shown with control and
  bidi characters escaped. Error messages never repeat a link's key or URL credentials.
- **Timeouts:** `--timeout` (env `HUSH_TIMEOUT`, default 2m) limits each API call, and
  `--idle-timeout` (env `HUSH_IDLE_TIMEOUT`, default 90s) aborts an upload, a download or a
  wait for a response after that long without progress. A slow transfer that keeps moving
  is never cut off. The client waits longer than the server's own deadlines, so you see
  the server's error rather than a client abort. It drops idle pooled connections after
  30s, before the server would close them.
- **Retries:** idempotent reads (server config, secret status) get up to 3 attempts with
  full-jitter exponential backoff (250 ms base, 4 s cap), honoring `Retry-After` (capped at
  30 s) within `--timeout`. File uploads (`send --file`, `respond --file`) are retried with
  the same upload token (up to 4 attempts) after network errors, 429/502/503/504,
  `outcome_unknown` and `upload_in_progress` (a repeated upload cannot store the file twice);
  `already_uploaded` on a retry counts as success, and the file must be unchanged. If the
  upload finally fails (or is interrupted), the CLI deletes the pending secret with its upload
  token (`DELETE /api/secrets/{id}`), so no link is printed for it, and a failed
  `respond --file` reply is withdrawn, so the request is open again. Creating, opening (which
  burns a one-time secret) and deleting are sent exactly once. If one of them fails mid-way,
  the CLI says whether the secret may already be stored or destroyed.
- **Expiry:** without `--expiration` (or `HUSH_EXPIRATION`, or `expiration` in the config
  file), `send` uses the server's `limits.defaultExpiry`, like the web form.
- **Links URL:** `--url` (and the server's `linksUrl`) must not carry a query or fragment:
  links are `{url}/s/{id}#{key}`, so either would make every link dead.
- **Output files:** with `-o` (and when saving under the sender's name) the destination is
  checked by creating the temporary file there *before* the secret is opened, so an
  unwritable path fails without burning anything.
- **Exit codes:** 0 ok, 1 usage or local error, 2 server/network, 3 decryption or access
  refused, 4 request closed (expired, revoked, already answered, unknown, or its key
  replaced), 5 no reply yet (`request fetch` too early or while the reply is still uploading,
  or `request status --wait` timed out), 130 interrupted (Ctrl-C; 143 for SIGTERM, 129 for
  SIGHUP).
- **Interrupts:** Ctrl-C, SIGTERM and SIGHUP stop the CLI cleanly: a partial download (a
  temporary `.hush-*.part` file with decrypted data) is removed, a pending upload is deleted,
  and the message says whether a one-time secret is now gone.
- **Generated secrets:** `send --generate` makes a new password and shares it: 20
  characters from upper and lower case, digits and symbols by default (`--length 8-128`,
  `--upper/--lower/--digits/--symbols=false`, `--avoid-lookalikes`), or a passphrase
  (`--passphrase`, `--words 3-20`, default 6, `--separator` `-`/`.`/`_`/`space`/`none`,
  `--capitalize`, `--add-digit`). The generator, its defaults and its strength figure are
  the web app's (see [DESIGN §4.13](docs/DESIGN.md)). The link goes to stdout as usual;
  the password is printed **once, on stderr**, after the link and only if the secret was
  stored, with its strength (`Generated password (about 129 bits; shown only now, keep it
  private): …`). It goes to stderr also when stderr is not a terminal, so redirect or
  capture stderr with care (`2>/dev/null` discards the only copy outside the secret).
  `--generate` never reads stdin, not even to check it, so it works inside
  `while read -r u; do …; done < users` (piped text is ignored, not sent: drop `--generate`
  to send it). It refuses `--file` and `--password-stdin` (use `HUSH_PASSWORD` for a link
  password); generator flags without `--generate`, character
  flags with `--passphrase` and passphrase flags without it are usage errors (exit 1).
- **Crypto:** the CLI uses the same encryption as the browser. Test vectors are checked in
  both directions (`testdata/`).

### Secret requests (automation)

A request asks someone to send *you* a secret. `hush-cli` covers the whole flow, so a
ticketing system or onboarding script can ask for a credential, post the link, wait, and
collect the reply — end-to-end encrypted with the same hybrid P-256 + ML-KEM-768 exchange
as the browser.

```sh
export HUSH_URL=https://hush.example.com
# 1. Create the request; the private key goes to a new 0600 file, the link to stdout.
printf 'DB password for ticket %s' "$TICKET" > label.txt
link=$(hush-cli request create --label-file label.txt --note-file note.txt \
         --expires 2d --response-expires 1d --key-out "req-$TICKET.json")
# 2. Post the link to the ticket (it carries no secret, only the key fingerprint
#    and the key for the label).
ticket-comment "$TICKET" "Please send it here: $link"
# 3. Wait for the reply: exit 0 answered, 4 expired/revoked, 5 still open at --timeout.
hush-cli request status --key "req-$TICKET.json" --wait --interval 30s --timeout 2d
# 4. Collect it, once: text to stdout, files to -o or their (sanitised) name.
hush-cli request fetch --key "req-$TICKET.json" -o "secret-$TICKET.txt"

# The other side (a person or another script) answers; the link comes from stdin
# ("respond -", first line) or HUSH_LINK rather than argv (which warns):
HUSH_LINK="$link" hush-cli respond < password.txt
HUSH_LINK="$link" hush-cli respond --file id_ed25519
{ printf '%s\n' "$link"; cat password.txt; } | hush-cli respond -
```

- **The key file** is the browser's v2 request export, byte for byte: paste it into the
  Import box on `/request`, or pass a browser export to `--key`. Both checks run on load:
  the stored public key must be rebuilt from the P-256 PKCS#8 key and the ML-KEM seed.
  `--key-out` never overwrites (it is created with `O_EXCL`, mode 0600, before the request
  exists), and the private key and manage token are never printed. The file names no
  server: set `--url`, `HUSH_URL` or the config file. `fetch` and `revoke` mark it
  `collected` / `cancelled`, as the browser does.
- **`respond`** pins the requester's key: it refuses unless the request's public key matches
  the full 256-bit fingerprint in the link, and unless the label and note decrypt with the
  label key in the link (a server can't swap or add text). It shows the label, the note and
  who asked (or that the requester is unverified) on stderr with control characters
  escaped, encrypts locally and sends the key version it fetched. If the requester replaced
  their key in the meantime the server answers 412 and nothing is stored; ask them for the
  new link. It reads the request and replies with the reply token derived from the link (a
  link without its label key, or a damaged one, gets "request not found"), and adds the MAC
  the requester checks.
- **`request fetch`** verifies the reply's MAC before printing or saving anything; a reply
  without a valid one exits 3 ("this reply can't be verified"). Key files must carry their
  `labelKey`.
- **Retries:** reading a request or its status is retried like other reads; creating,
  replying, rotating and revoking are sent once. If a reply's outcome is unknown (lost
  connection, timeout, 5xx), `respond` says so and stops. With `--retry` it asks the server
  and, only if the request is still open, sends the very same encrypted reply once more.
- **`request rotate`** replaces the key pair: the new key is written to the key file first
  (temp file, fsync, rename, 0600), then sent. If the server refuses, the old file is put
  back byte for byte; if the outcome is unknown, the new key is kept next to it as
  `FILE.1`. Links sent before stop working; send the new one it prints. The label key (and
  so the reply token) stays the same: to shut out everyone who had an old link, revoke the
  request and create a new one.
- **`request revoke`** cancels the request and deletes an uncollected reply. Repeating it is
  safe.

## HTTP API

[`docs/openapi.yaml`](docs/openapi.yaml) describes the whole HTTP API as OpenAPI 3.1: every
endpoint with its parameters, request and response schemas, statuses and error codes, headers
(`X-Hush-Client`, the per-secret token headers, the responder's `X-Reply-Token`, `Retry-After`,
`X-Request-ID`, `X-Hush-Build`),
authentication, caching and CORS. The contract test (`internal/server/openapi_test.go`)
checks it against the server's routes and real traffic on every `go test ./...`, so it is
current. [DESIGN §2](docs/DESIGN.md#2-http-api) explains the reasons behind it.

View it with any OpenAPI 3.1 viewer (for example `npx @redocly/cli build-docs docs/openapi.yaml`
renders it to one HTML page, or paste it into Swagger Editor),
or generate client stubs from it.

The API carries only ciphertext: a client must encrypt and decrypt itself. Implement the
formats of [DESIGN §1](docs/DESIGN.md#1-cryptography-all-in-the-browser-server-never-sees-keys-or-plaintext)
and check your implementation against the test vectors in `testdata/`
(`crypto-vectors.json`, `crypto-vectors-go.json`, `reply-auth-vectors.json`, and the strict
JSON cases in `strict-json.json`), or use [`hush-cli`](#command-line-client)
(its Go implementation is `internal/hushcrypto`).

## Project layout

```
cmd/hush           server entrypoint
cmd/hush-cli       command-line client
internal/hushcrypto  Go implementation of the browser crypto (used by the CLI)
internal/passgen   password/passphrase generator (CLI) and the EFF wordlist (also the web chunk)
examples/compose   Docker Compose / Podman stack: Hush + Valkey + SeaweedFS (S3)
charts/hush        Helm chart (values schema, helm-unittest tests, kind test values in ci/)
internal/config    YAML config, env expansion, validation
internal/store     record store: SQLite, Redis/Valkey, memory (shared conformance tests)
internal/blob      encrypted file storage: disk, S3
internal/auth      OIDC login, sessions, allow-lists, mock provider
internal/server    HTTP API, middleware, SPA serving, expiry sweeper
internal/events    event bus → audit, webhook, metrics
web/               React + TypeScript frontend (crypto in web/src/crypto)
docs/DESIGN.md     API contract and cryptographic format
docs/openapi.yaml  HTTP API as OpenAPI 3.1 (checked by internal/server/openapi_test.go)
docs/REPOSITORY_SETUP.md  GitHub settings, release process, verification
scripts/           chart lint, chart and Compose smoke tests, version-sync check
tools/             pinned CI tools (go.mod for `go tool`, images.Dockerfile for the rest)
.github/           workflows (CI, lint, nightly, CodeQL, Scorecard, release, Dependabot
                   auto-merge), composite actions, Dependabot
```

## Testing

```sh
make test     # go vet, go test -race, tsc, vitest (crypto unit tests)
make e2e      # Playwright end-to-end suite (needs Google Chrome installed)
make test-all # both
scripts/compose-smoke.sh   # Compose stack (Valkey + SeaweedFS) with a CLI round trip
scripts/chart-lint.sh      # Helm chart: lint, kubeconform, kube-linter, unit tests, docs
scripts/chart-smoke.sh charts/hush/ci/valkey-values.yaml \
  --set image.repository=hush --set image.tag=dev --set image.pullPolicy=Never
                           # chart in a kind cluster with the image loaded (CONTRIBUTING.md)
```

`HUSH_TEST_SENTINEL=1 go test -count=1 -run TestSentinelFailover -v ./internal/store/` runs the
Sentinel integration test: with podman, a Valkey primary, a replica and three Sentinels on their
own network, the store's operations through Sentinel, then `SENTINEL FAILOVER` under traffic
(Hush keeps working, no one-time secret is consumed twice). It removes its containers
(`hush-sentinel-test-<pid>-*`) and network afterwards.

CI (`.github/workflows/`) runs these on every pull request, plus a coverage gate
(`.testcoverage.yml`), the GoReleaser release build as a dry run, a licence and vulnerability
check of the dependencies (Trivy, `trivy.yaml`) and a secret scan of the whole history
(gitleaks); the `perf` e2e project, a 5x race run, fuzzing and vulnerability scans run nightly. See [CONTRIBUTING.md](CONTRIBUTING.md)
for linters and commit conventions, and [SECURITY.md](SECURITY.md) to report a vulnerability.

The end-to-end suite (`web/e2e/`) builds the app, starts ten real server instances with
different configs (`web/e2e/configs/`), a signature-checking webhook receiver and an SMTP
sink (`cmd/hush-smtp-sink`), then
drives the UI in Chrome and Firefox. Every test fails on any uncaught browser error or CSP violation.

| Spec | Covers |
|---|---|
| `secrets` | one-time burn, link-preview safety, multi-view, password retry without burning, separate key, wrong key, hide/copy, custom expiry |
| `files` | 3.5 MB multi-chunk file with password and note (checked byte for byte), empty files, multi-view downloads, size limit |
| `receipts` | pending → opened → destroyed, view counts, revoking from the tracking page |
| `requests` | text and file replies, single-reply rule, missing inbox key, cancellation, requester identity |
| `auth-dashboard` | mock OIDC sign-in, domain and email allow-lists, look-alike domains, unverified email, `?next=` open redirect, sign-out, dashboard listing, revoking and cancelling, cross-user isolation |
| `ops` | audit-log contents (no secret material), signed webhook delivery, Prometheus metrics, health check |
| `branding-readonly` | theme, logo, colours, custom CSS, footer, read-only reader sharing the writer's database, disabled features |
| `security` | security headers, CSRF, key and plaintext never sent to the server, rate limiting, tamper detection, mobile layout |
| `api-crypto` | TypeScript crypto ↔ Go server compatibility at the API level |
| `csp-strict` | the built app under the strictest policy (`style-src 'self'`, Trusted Types with only the service worker's policy, COEP/CORP, a locked-down Permissions-Policy) injected by rewriting real responses: text, file, request and receipt flows, help, theme and language switches, branding; negative controls prove the policy is enforced |
| `network` | a misbehaving server via `page.route`: 502/503 on GETs retried automatically (Retry-After honoured), create never retried, hung status/open calls end in "didn't respond" with Try again, stalled uploads/downloads time out and can be retried or cancelled, 429 countdown, 507, `outcome_unknown`; every state checked for layout shift and on phones |
| `prefetch` | `prefetchSecret: false` (top-level and under `policy`): no status lookup, generic one-time warning, open first then password, files, separate key |
| `i18n` | the main flows in German (create, open, files, requests, receipts, help) with no overflow at 320 px and no layout shift; the switcher keeps form input, persists, sets `<html lang>`, and hides with `ui.languageSwitcher: false` |
| `validation` | hostile server answers: wrong sizes, foreign download URLs, unsafe file names and MIME types, malformed config/status/open/request bodies, strict base64url keys, redirects |
| `requests-keys`, `respond-integrity` | request key replacement (store first, restore on failure), labels at the code-point limit, links always carrying the label key, swapped or injected labels/notes refusing the form, `keyVersion` and `412 key_changed`, a 503 on the request fetch, the reply token in a header (a wrong one: "doesn't exist"; a reply without it: 404), the inbox refusing a reply without a valid MAC |
| `recovery` | error recovery via `page.route` against the real server: a lost upload answer retried into `already_uploaded` (create and request replies, file checked byte for byte), `upload_in_progress` waited out with the same token and bytes, `408 too_slow`, a proxy's HTML 504 on the one-time open ("may have been opened", no retry), pages without WebCrypto (nothing fetched, the secret survives), requests whose reply file is still uploading (`fulfilling`) for responder, inbox and list, the notice after a sign-out the server couldn't revoke, and slow (throttled) create and reply uploads whose result replaces a scrolled form without moving anything; English and German, every state checked for layout shift and on phones |
| `generator` | password generator for the secret and the link password: fill, copy, in-page "replace your text?" question, keyboard-only use, options remembered without the value, the passphrase word list as a separately fetched file with integrity and its CC BY attribution (a tampered file refused, a stalled one timing out and retried, a failed one moving nothing) from Hush, a separately hosted UI and an asset origin (`http.assets_url`, CORS), `ui.passwordGenerator: false`, German; desktop and phones, no layout shift while generating, opening options or waiting for the word list |
| `nav` | the header nav signed out and in, English and German, on desktop and phones: one row (below 768 px its own row, scrolling sideways, with the account action beside the brand), no space held for the replies badge, the badge covering no text and moving nothing, the current page's link in view |
| `prerender` | every route's prerendered first view, in both languages and every branding, drawn over by the app with nothing moving; the boot script's and stylesheet's hashes; pages that depend on the session never shared-cacheable |
| `pwa` | the manifest and icons; the service worker stores only the build's files and the offline page; page loads come from the server once; offline: the offline page in English and German, then "Try again" opens the link with its key (Chrome; Playwright's Firefox can't take a worker offline) |
| `mobile`, `layout-shift` | phone-320/390 and tablet-768 projects: tap targets ≥ 44 px, inputs ≥ 16 px, no horizontal overflow, CLS ≈ 0 (these projects also run `network`, `prefetch`, `i18n`, `recovery`, `generator` and `nav`) |

Run `npx playwright test --ui` in `web/` to debug a test interactively.

## Languages

The web app ships English and German (formal "Sie"). The language is the one saved from the
switcher in the footer (`localStorage` key `hush:lang`), else the first supported entry of the
browser's `navigator.languages`, else English. `ui.languageSwitcher: false` hides the switcher;
the browser's languages then decide and a saved choice is ignored. Catalogs are typed TypeScript
modules (`web/src/i18n/en/*.ts`, `web/src/i18n/de/*.ts`): the compiler rejects a German catalog
with a missing, extra or differently-placeholdered key, and dates, numbers, sizes and plurals use
`Intl`. Server errors are shown by their `code`, translated, never as the server's English text.
To add a language, add its catalog files and an entry in `web/src/i18n/core.ts`.

## Known limitations

- Redis/Valkey: standalone or Sentinel-managed (see [Redis Sentinel](#redis-sentinel)); Redis Cluster is not supported.
- Large files are fully encrypted in the browser before upload. The limit is browser
  memory, which is comfortable up to a few hundred MiB.
- Webhook retries are held in memory and lost on restart.

## License

[MIT](LICENSE). Copyright (c) 2026 HBT GmbH.

The passphrase generator uses the EFF large wordlist
(`internal/passgen/eff_large_wordlist.txt`, unchanged, from
<https://www.eff.org/files/2016/07/18/eff_large_wordlist.txt>) by the Electronic Frontier
Foundation, licensed under [CC BY 3.0 US](https://creativecommons.org/licenses/by/3.0/us/).
It is embedded in `hush-cli` and served by the web app as a separate asset
(`assets/wordlist-<hash>.txt`: the words only, without the dice numbers, under a header with
this attribution). See [NOTICE](NOTICE).
