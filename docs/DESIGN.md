# Hush — design & API contract

Hush is a self-hosted, end-to-end encrypted secret sharing service (Yopass-style)
that includes the "enterprise" feature set out of the box:

| Feature | Where |
|---|---|
| E2E encrypted text + file secrets, one-time links, expiry, optional password | core |
| OpenID Connect login (creators only) + email-domain / email allow-lists | `internal/auth` |
| Custom theme, logo, app name, custom CSS | `internal/config`, `/api/config` |
| Structured NDJSON audit log | `internal/audit` |
| Secret requests (collect a secret E2E from someone else) | `/api/requests` |
| Read receipts (+ revoke link) | `/api/receipts` |
| Signed webhooks for lifecycle events | `internal/webhook` |
| Large file uploads (streamed, chunked AEAD, disk or S3 storage) | `internal/blob` |
| Prometheus metrics, read-only mode, rate limiting, dashboards | misc |

Everything is enabled/disabled by configuration — there is no license gate.

## 1. Cryptography (all in the browser; server never sees keys or plaintext)

Encoding: **base64url without padding** everywhere (`b64u`).

### 1.1 Secret key & key schedule

* `K` = 32 random bytes (the *link key*). Placed in the URL fragment: `/s/{id}#{b64u(K)}`.
  "Share key separately" mode puts the link without fragment and the key in a separate box;
  the recipient pastes the key.
* Optional password `P`:
  `pwk = PBKDF2-SHA256(utf8(NFC(P)), salt, 600_000 iterations, 32 bytes)` (password Unicode-NFC-normalised, so the same password typed on different keyboards/OSes matches); `ikm = K || pwk`.
  Without password `ikm = K`.
* `metaKey = HKDF-SHA256(ikm, salt=utf8("hush/v1"), info=utf8("meta"), 32 bytes)` (AES-256-GCM)
* `fileKey = HKDF-SHA256(ikm, salt=utf8("hush/v1"), info=utf8("file"), 32 bytes)` (AES-256-GCM)

### 1.2 Envelope (the `ciphertext` field of a secret, max `limits.maxSecretBytes` after decoding)

```
byte 0      version = 0x01
byte 1      flags   (bit0 = password protected)
[16 bytes]  PBKDF2 salt (present iff bit0)
12 bytes    AES-GCM IV (random)
rest        AES-GCM(metaKey, iv, plaintext, aad = bytes[0 .. before IV])   (includes 16-byte tag)
```

Plaintext is UTF-8 JSON, one of:

```jsonc
{ "v": 1, "type": "text", "text": "..." }
{ "v": 1, "type": "file", "name": "a.pdf", "mime": "application/pdf",
  "size": 12345 /* plaintext bytes */, "chunkSize": 1048576, "nonce": "<b64u 8 bytes>",
  "text": "optional note" }
```

### 1.3 File stream (uploaded separately, streamed to disk/S3)

Plaintext split into chunks of `chunkSize` bytes (last may be shorter; an empty file is one
empty chunk). Chunk `i` (0-based):
`AES-GCM(fileKey, iv = nonce(8) || uint32_be(i), plaintext_chunk, aad = [isLast ? 0x01 : 0x00])`.
Ciphertext stream = concatenation of encrypted chunks.
`chunkSize` MUST be 1..67108864 (64 MiB); decryptors reject anything else (encryptors use 1 MiB).
`encryptedSize = size + 16 * max(1, ceil(size / chunkSize))`. This is `fileSize` in the API.
The decryptor MUST verify the final chunk has `isLast` (prevents truncation). It decrypts while
streaming; the plaintext Blob is held in browser memory (or browser-managed disk) until saved.

### 1.4 Secret requests — hybrid post-quantum key exchange (P-256 ECDH + ML-KEM-768)

Replaces the P-256-only scheme. The exchange is secure if *either* ECDH P-256 or ML-KEM-768
(FIPS 203) holds, which protects replies against "harvest now, decrypt later". Request format
version byte = `0x02`. There is no v1 compatibility: requests are short-lived.

**Requester keys**
* A P-256 ECDH key pair `(ecPriv, ecPubRaw)`, where `ecPubRaw` is 65 bytes uncompressed.
* An ML-KEM-768 key pair generated from a 64-byte random seed `pqSeed = d || z` (FIPS 203
  `ML-KEM.KeyGen_internal(d, z)`; Go `mlkem.NewDecapsulationKey768(seed)`, noble
  `ml_kem768.keygen(seed)`). The encapsulation key `pqEK` is 1184 bytes.
* `requestPublicKey = 0x02 || ecPubRaw (65) || pqEK (1184)`, 1250 bytes in total. It is sent as
  `publicKey` (b64u), both on create and on `PUT /api/requests/{id}/key`.
* Fingerprint: `fp = b64u(SHA-256(requestPublicKey))`, 43 chars, the full 256 bits.
  Responder link: `/r/{id}#{fp}` or `/r/{id}#{fp}.{b64u(labelKey)}`.

**Responder**
1. Verify `fp` against the fetched `publicKey`, using the full 256 bits in constant time.
   Refuse to encrypt on a mismatch.
2. Parse `0x02 || ecPub || pqEK`. Reject any other length or version.
3. Do both exchanges:
   * ECDH: generate an ephemeral P-256 key; `ssEC = ECDH(ephPriv, ecPub)` (32 bytes).
   * ML-KEM: `(pqCT, ssPQ) = ML-KEM-768.Encaps(pqEK)`; `pqCT` is 1088 bytes, `ssPQ` 32 bytes.
4. Build `responseKeyMaterial = 0x02 || ephPubRaw (65) || pqCT (1088)`, 1154 bytes. It is sent as
   `ephemeralPublicKey` (b64u; field name kept).
5. Combine both secrets (an X-Wing-style transcript-bound combiner):
   ```
   K = HKDF-SHA256(
         ikm  = ssPQ || ssEC,
         salt = SHA-256(requestPublicKey || responseKeyMaterial),
         info = utf8("hush/v2 request ") || utf8(requestId),
         L    = 32)
   ```
6. The reply is a normal secret (§1.2) with link key `K`.

**Requester** recomputes `ssEC` from `ecPriv` and `ephPubRaw`, and `ssPQ = ML-KEM.Decaps(pqDK, pqCT)`,
then derives `K` the same way. A tampered `pqCT` yields a different `ssPQ` (implicit rejection),
so AES-GCM fails.

**Server validation**
* `publicKey`: exactly 1250 bytes; byte 0 = 0x02; bytes 1..65 a valid uncompressed P-256 point;
  bytes 66.. a valid ML-KEM-768 encapsulation key (`mlkem.NewEncapsulationKey768`, which runs the
  modulus check).
* `ephemeralPublicKey`: exactly 1154 bytes; byte 0 = 0x02; bytes 1..65 a valid P-256 point.
  The ciphertext can't be validated, which is by design.

**Local storage / export**
Record `v: 2` = `{ "v":2, "id", "privateKey": b64u(pkcs8 P-256), "pqSeed": b64u(64 bytes),
"publicKey": b64u(requestPublicKey), "manageToken", "labelKey", "label", "createdAt",
"expiresAt", ... }`.
* Import checks that the stored public key matches both private parts: it re-derives the
  P-256 public key from the pkcs8 and pqEK from the seed.
* Import rejects `v: 1`.

**Implementations**
* Browser: WebCrypto for P-256, HKDF and SHA-256; `@noble/post-quantum` (`ml_kem768`, pure JS,
  so no WASM and no CSP change) for ML-KEM.
* Go (`internal/hushcrypto`, CLI, tests): `crypto/ecdh`, `crypto/mlkem`, `crypto/hkdf`.
* Cross-tests: deterministic vectors (fixed seeds, fixed ephemeral key, and fixed encapsulation
  randomness via noble `encapsulate(pk, msg32)` / Go `crypto/mlkem/mlkemtest.Encapsulate768`)
  generated by TS and verified byte-exact by Go, and the reverse.
* e2e: a browser requester with a CLI-less Go responder via the API, and the browser on both sides.

**Storage, inbox and UI (unchanged apart from the v2 record)**

* **Private key storage:** only in the requester's browser, `localStorage["hush:req:{id}"]` =
  JSON `{ "v":2, "id", "privateKey": b64u(pkcs8), "publicKey": b64u(raw), "manageToken",
  "labelKey": b64u|null, "label": string, "createdAt", "expiresAt", "collected"?: bool,
  "cancelled"?: bool }`. This is a client-side trust boundary (same-origin scripts and anyone with
  the browser profile can read it), exactly as in Yopass. It is never put in a URL.
  * **Inbox:** `/inbox/{requestId}` (no fragment) loads the key from localStorage.
  * **Export / import:** the record JSON can be copied out and pasted into another browser
    (import refuses to overwrite a different key for the same id).
  * `/request` lists the requests stored in this browser (status via the manage token).
  * The inbox polls the response endpoint every 15 s while `open`.

## 2. HTTP API

* JSON bodies, `Content-Type: application/json` unless noted.
* **All non-GET requests to `/api/*` must send header `X-Hush-Client: 1`** (CSRF defence;
  the server rejects them with 403 otherwise).
* Errors: `{ "error": "human readable", "code": "machine_code" }` with proper HTTP status.
  Codes: `bad_request`, `not_found`, `unauthorized`, `forbidden`, `too_large`, `read_only`,
  `not_ready`, `conflict`, `rate_limited`, `internal`, `quota_exceeded` (429),
  `key_changed` (412), `storage_full` (507), `unavailable` and `outcome_unknown` (503),
  and for file uploads `too_slow` (408), `already_uploaded` and `upload_in_progress` (409, with
  `Retry-After`) — see §2.2.
* Only a missing record is 404. Any other storage error is 503 `unavailable` with
  `Retry-After: 5` (every 503 carries it); a full store (Redis `maxmemory`, a full SQLite disk,
  `ENOSPC` while storing a file) is 507 `storage_full`. A record that no longer decodes answers
  500 `internal` once (logged) and is then expired, so later requests get 404. A failure of the
  file store (disk, S3) is 503 too, never 400 or 404.
* A request whose client went away (its context was cancelled) is recorded as status 499 in
  metrics and the access log; nothing is sent, and it is not logged as an outage.
* Every response carries `X-Request-ID`: a trusted proxy's (`trusted_proxies`) value when it
  matches `[A-Za-z0-9._:-]{1,64}`, otherwise a random one. The operational log's access line
  (Debug) and every error line logged while handling the request carry it as `request_id`.
* Request bodies are strict: `Content-Type: application/json` (optionally `charset=utf-8`),
  one JSON object, no unknown, duplicate or case-variant field names, nothing after it → 400.
* Binary fields are unpadded base64url (RFC 4648 §5): no padding, whitespace or non-canonical
  trailing bits → 400. Path IDs must match `[A-Za-z0-9_-]{8,64}` → otherwise 404.
* Timestamps are RFC 3339 strings. Durations are integer seconds.

### 2.1 Config & identity

`GET /api/config` →
```jsonc
{
  "appName": "Hush",
  "logoUrl": "/branding/logo.svg" | null,
  "theme": { "primary": "#...", "accent": "#...", "mode": "system|light|dark",
             "customCss": "/branding/custom.css" | null },
  "footer": "text" | null,
  "auth": { "enabled": true, "loginUrl": "/auth/login", "logoutUrl": "/auth/logout",
            "requireForCreate": true },
  "limits": { "maxSecretBytes": 1048576 /* decoded envelope, for THIS caller's new secrets: signed out
                                           -> limits.max_secret_bytes_anonymous (64 KiB) */,
              "maxSecretBytesSignedIn": 1048576 /* limits.max_secret_bytes: signed-in creators, API tokens,
                                                   and replies to a request (always, even signed out) */,
              "maxFileBytes": 104857600 /* encrypted stream */,
              "expiries": [3600, 86400, 604800], "defaultExpiry": 86400,
              "maxExpiry": 2592000, "allowCustomExpiry": true },
  "features": { "files": true, "requests": true, "receipts": true, "readOnly": false },
  "user": { "email": "a@b.c", "name": "A" } | null
}
```
`GET /api/me` → `{ "user": {...} | null }`.

The document for signed-out callers is identical for every request (nothing in it depends on
request headers such as `Accept-Language`, so it carries no `Vary`); it is encoded once and
served from memory.

Auth (server-rendered redirects, not JSON):
`GET /auth/login?next=/path`, `GET /auth/callback`, `POST /auth/logout` (form or fetch with
`X-Hush-Client`; responds 303 → `/`). When `auth.enabled && requireForCreate` and the user
is not logged in, create endpoints return 401 `unauthorized`; the UI then shows a
"Sign in to create secrets" call to action linking to `loginUrl?next=<current path>`.

### 2.2 Secrets

`POST /api/secrets`
```jsonc
// request
{ "ciphertext": "<b64u envelope>", "expiresIn": 86400, "oneTime": true,
  "passwordProtected": false, "hasFile": false, "fileSize": 0 /* encryptedSize if hasFile */ }
// 201 response
{ "id": "...", "expiresAt": "...",
  "receiptToken": "..." | null,   // UI builds /receipt#{receiptToken}
  "uploadToken": "..." | null }   // present iff hasFile
```

`PUT /api/secrets/{id}/file` — headers `X-Upload-Token`, `Content-Type: application/octet-stream`,
`Content-Length` = declared `fileSize`. Body is the encrypted stream. 204 on success. Until this
succeeds the secret's state is `pending` and cannot be opened (`409 not_ready`).
Answers, and what a client does with them (the CLI and web retry with the same token):

| Status / code | Meaning | Client |
|---|---|---|
| 204 | stored | done |
| 409 `already_uploaded` | the file is already stored (a retry after a lost 204) | treat as success |
| 409 `upload_in_progress` + `Retry-After` | another attempt holds the file (a stalled one is stopped first) | wait, retry |
| 408 `too_slow` | below `limits.min_transfer_bytes_per_sec` after 30 s, or stalled for `http.transfer_idle_timeout` | retry on a better connection |
| 400 `bad_request` | `Content-Length` ≠ `fileSize`, or the body was short | fix / retry |
| 503 `unavailable` / 507 `storage_full` | the record or file store failed / is full | retry later |
| 404 `not_found` | wrong token, or the secret is gone (revoked, expired, a reply past `reply_upload_window`) | give up |

Any failed attempt hands the secret back to `pending` (the final pending → ready update is
detached from the request, so a client aborting at 100 % can't leave it stuck), and the upload
token stays valid until the secret is gone.

`GET /api/secrets/{id}` (does NOT burn) →
`{ "id", "oneTime", "hasFile", "fileSize", "passwordProtected", "expiresAt", "ready": bool }` or 404.

`POST /api/secrets/{id}/open` (burns one-time text secrets atomically) →
```jsonc
{ "ciphertext": "<b64u>", "oneTime": true, "hasFile": true, "fileSize": 123,
  "passwordProtected": false,
  "downloadUrl": "/api/secrets/{id}/file" | null,   // present iff hasFile
  "downloadToken": "..." | null }                    // present iff hasFile
```
Every `open` counts as a view. For a file secret it issues a download token (credentials travel
in headers, never in URLs). For a one-time file the token is single-use: `open` claims the
secret (any later `open` → 404) and the secret + blob are deleted when the download ends.
For a multi-view file the token is valid until the secret expires.

`GET /api/secrets/{id}/file` — header `X-Download-Token` → `application/octet-stream`,
`Content-Length` set. `HEAD` never consumes a one-time file. If the file store fails before any
byte is sent, the answer is 503 `unavailable` and a one-time claim is restored, so the same token
works again. After a one-time download the record delete is retried; if it still fails, the
record expires later and the sweeper treats it as burned.

### 2.3 Read receipts

Receipt token is shown to the creator once; server stores only `sha256(token)`.
Header `X-Receipt-Token: <token>`.

`GET /api/receipts` →
```jsonc
{ "secretId": "...", "createdAt": "...", "expiresAt": "...", "oneTime": true, "hasFile": false,
  "status": "pending|viewed|burned|expired|revoked",
  "views": 0, "firstViewedAt": null, "lastViewedAt": null }
```
`DELETE /api/receipts` → revokes (deletes) the secret; 204.

Receipts are retained until `expiresAt + receipts.retention` (default 7 days).

### 2.4 Secret requests

`POST /api/requests` (auth like create)
```jsonc
{ "publicKey": "<b64u requestPublicKey (§1.4, 1250 bytes)>", "label": "<b64u envelope sealed with labelKey> | \"\"",
  "expiresIn": 604800, "responseExpiresIn": 86400 }
// label: at most 4 * requests.max_label_length + 512 bytes after decoding (400 otherwise);
// an envelope sealing an empty label is accepted (links always carry the labelKey).
// 201
{ "id": "...", "expiresAt": "...", "manageToken": "..." }
```
`GET /api/requests/{id}` (public; for responder) →
`{ "id", "label" /* encrypted, as stored */, "publicKey", "keyVersion": 1, "expiresAt",
   "status": "open|fulfilling|fulfilled|cancelled|expired", "requestedBy": "a@b.c" | null }`
`keyVersion` starts at 1 and increments with every key replacement (§4.7).
`requestedBy` is null when the requester was not signed in; the UI then warns the responder
that the requester's identity is unverified.

`POST /api/requests/{id}/response` (anonymous allowed)
```jsonc
{ "ciphertext": "<b64u>", "ephemeralPublicKey": "<b64u responseKeyMaterial (§1.4, 1154 bytes)>",
  "keyVersion": 1, "hasFile": false, "fileSize": 0 }
// 201
{ "secretId": "...", "uploadToken": "..." | null }
```
Only one response per request (`409 conflict` afterwards). The response secret is one-time and
expires after `responseExpiresIn`. `keyVersion` is required (400 if missing) and must equal the
request's current version: otherwise 412 `key_changed` ("the requester replaced their key; ask
them for a new link") and the request stays open. The check is atomic with fulfilment, so a reply
encrypted to a replaced key is never accepted. Fulfilment deletes the stored label and note
ciphertext.

**Fulfilling.** A text reply makes the request `fulfilled` at once. A reply with `hasFile: true`
makes it `fulfilling`: answered, but the file is still being uploaded. It becomes `fulfilled`
(and `request.fulfilled` is emitted, the requester notified) when that upload completes; the
update is retried, and a request read while its reply's file is already stored is settled then.
While fulfilling, further responses and key replacements get 409 `conflict`, the requester's
`GET …/response` reports `fulfilling` with `secretId: null` (nothing to collect yet), and the
responder may retry the upload with the same upload token (§2.2). The pending reply secret
expires after `requests.reply_upload_window` (default 1h, `> 0`, at most `limits.max_expiry`)
instead of `responseExpiresIn`; when the file is stored it gets its full lifetime back. If the
window passes first, the sweeper deletes the reply secret and its partial data, releases its
quota and reopens the request (`open`, same `keyVersion`, label and note kept), emitting
`request.reopened`; a late upload then gets 404.

`GET /api/requests/{id}/response` — header `X-Request-Token: <manageToken>` →
`{ "status": "open|fulfilling|fulfilled|cancelled|expired", "secretId": "..." | null,
   "ephemeralPublicKey": "..." | null, "fulfilledAt": "..." | null }`
`DELETE /api/requests/{id}` — header `X-Request-Token` → cancels; 204.

### 2.5 Dashboard (logged-in users only)

`GET /api/me/secrets` → `{ "items": [ receipt objects as in 2.3 plus "id" (receipt id) ], "truncated": false }`
`DELETE /api/me/secrets/{secretId}` → revoke own secret; 204.
`GET /api/me/requests` → `{ "items": [ { "id", "label" /* encrypted */, "status", "createdAt", "expiresAt", "fulfilledAt" } ], "truncated": false }`
Both lists hold at most 500 items, newest expiry first; `truncated: true` when more exist.
(the UI decrypts labels with the locally stored `labelKey` when this browser has it).
`DELETE /api/me/requests/{id}` → cancel own request; 204.

### 2.6 Ops

`GET /healthz` → `ok` (liveness: 503 JSON `{"code":"unavailable","error":…}` with
`Retry-After: 5` when the database is down).
`GET /readyz` → `{"status":"ok"}`, or 503 `{"status":"draining","code":"unavailable",…}` with `Retry-After` once shutdown has begun
(readiness: load balancers route on this).

Shutdown (SIGTERM/SIGINT; `http.*`): (1) `/readyz` 503, serving normally for `shutdown_delay`;
(2) for up to `shutdown_drain` (ends early when no connections remain) HTTP/1.x responses carry
`Connection: close`; (3) `http.Server.Shutdown` (HTTP/2 GOAWAY) waits for in-flight requests until
`shutdown_timeout` minus a reserve of min(timeout/5, 5 s); (4) remaining connections are closed
and logged by state, exit code 1. Handlers of cut connections may still be running (e.g.
detached cleanup): the store is closed only once they finished, waiting at most 3 s within the
budget (otherwise it is left to process exit). Then the sweeper stops, mail and webhook queues are flushed
(undeliverable items counted and logged), and the stores close. A second signal exits with 2.
`delay + drain < timeout`; the orchestrator's grace period must exceed `shutdown_timeout`.
Startup retries Redis and S3 (0.5 s doubling to 5 s, ±25 % jitter) for up to `startup_timeout`,
and loads the file-naming key (§2.10) before serving.

Record stores (`internal/store`, one conformance suite for all):
* **SQLite** (WAL): one writer connection plus a read pool; writes
  are queued and group-committed, at most 256 operations or 8 MiB of payload per transaction (a
  larger single operation runs alone). Every operation keeps its own outcome: an operation
  whose context ended while queued never runs (a cancelled create is never stored), a failed
  batch is rolled back and its operations re-run one by one so a bad one fails alone, and a full
  disk answers that operation `ErrStorageFull`. A `PASSIVE` checkpoint runs every 100 ms;
  `wal_autocheckpoint` stays as a backstop and `journal_size_limit` (64 MiB) trims the WAL.
  `Close` answers still-queued operations with an error.
* **Redis/Valkey**: create (with its index entries) and the one-time consume (read + delete)
  are Lua scripts, one atomic round trip each. A connection lost after a consume was sent is
  `ErrOutcomeUnknown` (never retried). Updates (file claims, request state) keep
  `WATCH`/`MULTI`/`EXEC`, preceded by a plain existence check so a missing record costs one
  round trip.
* The hourly re-derive of `max_total_bytes` scans secret records by kind (SQLite in pages of
  1000 rows, Redis by `SCAN` with pipelined reads), at most 1 000 000 per run.
`GET /metrics` (Prometheus; off by default; served on `metrics.addr`,
or on the main listener when `metrics.addr` is empty).
Static branding assets: `/branding/*` from `theme.assetsDir`. URLs the server emits for them
(custom CSS, a `/branding/` logo or favicon) carry `?v=<content hash>`.

#### 2.6.1 Process sandbox

`internal/sandbox`, applied by `cmd/hush` only (never in `server.New`, so tests that start
servers in-process are not sandboxed), on Linux, after the config is loaded and **every
listener is bound** (main and `metrics.addr`, both plain TCP: `SetMultipathTCP(false)`,
since Landlock's bind rule covers only classic TCP), before serving: the metrics server and
the sweeper start only after it, and listeners bound before a failure are closed. The TLS key
pair is loaded into `tls.Config` before that, so `ServeTLS` never reads the files. Order: Landlock, then
seccomp. Neither can be undone. `-health-check` (a separate short-lived process) applies
nothing. macOS/Windows: no-op, logged at Debug.

Config: `security.landlock`, `security.seccomp` (default `true`; env
`HUSH_SECURITY_LANDLOCK`, `HUSH_SECURITY_SECCOMP`). Off is valid and logs a Warn at startup.
The startup line carries `sandbox=landlock:v<N>+seccomp` (or the active part, or `off`).

**seccomp** (classic BPF via `golang.org/x/net/bpf`, `SECCOMP_SET_MODE_FILTER` with
`SECCOMP_FILTER_FLAG_TSYNC` after `PR_SET_NO_NEW_PRIVS`; amd64 and arm64):
1. `seccomp_data.arch` ≠ native (`AUDIT_ARCH_X86_64` / `AUDIT_ARCH_AARCH64`) → `ERRNO(EPERM)`
   (i386 `int 0x80`, AArch32 compat).
2. amd64: `nr & __X32_SYSCALL_BIT` → `EPERM` (the whole x32 ABI).
3. `nr` = `execve`, `execveat`, `listen` or `io_uring_setup` → `EPERM`. `listen`: every
   Hush listener listens before the filter; Landlock checks only `bind`, and `listen` on an
   unbound socket autobinds it to a random port. io_uring: `IORING_OP_SOCKET`/`_LISTEN`
   would act without a syscall seccomp sees; Go doesn't use io_uring.
4. `nr` = `socket` or `socketpair` and the low 32 bits of `args[2]` (the `int` protocol;
   offset 32, little-endian) = `IPPROTO_MPTCP` (262) → `EPERM`, in any domain. Landlock's
   TCP rules don't cover MPTCP on kernels with its erratum 1 fixed, so an MPTCP listener
   would bypass the bind rule. No other syscall creates sockets on amd64/arm64 (`accept`
   only clones an existing listener; i386 `socketcall` is a foreign ABI, step 1).
5. Anything else → `ALLOW`.

Availability is probed first with `seccomp(SECCOMP_GET_ACTION_AVAIL, SECCOMP_RET_ERRNO)`:
any error there (no filter support, kernel < 4.14, a runtime profile denying `seccomp(2)`),
or another architecture: Warn, continue. After a successful probe every install error (a
broken filter's `EINVAL` included) or a TSYNC thread failure fails startup. The program is built with named jump targets
(`internal/sandbox/filter.go`) and tested in `x/net/bpf`'s VM for both architectures.
Seccomp matters even with Landlock: Landlock does not cover
files on the kernel's internal mounts, so a `memfd` copy of a program still executes under
Landlock alone (`internal/sandbox` tests show this).

**Landlock** (`github.com/landlock-lsm/go-landlock`, best effort: the kernel's ABI, lowered
from 6 to 5 unless it reports the signal-scoping erratum fix). Handled: every file system
right (so **execute is denied everywhere**: no rule grants it), TCP bind (ABI ≥ 4),
the abstract-unix-socket and signal scopes (ABI ≥ 6). Not handled: TCP connect and UDP
(OIDC, SMTP, webhooks, Redis, S3 and DNS are operator-chosen). No Landlock: Warn, continue.
A rule path that is missing fails startup for read-write rules; read-only ones are skipped.
Paths are resolved (`filepath.EvalSymlinks`) before rules are added: Landlock checks the real
path. Every rule path is also held open (`O_PATH`) for the process's lifetime: a rule
belongs to an inode, and procfs makes a new inode for `/proc/<pid>` when memory pressure has
evicted the dentry, which silently dropped the metrics rules (reproduced with
`drop_caches`; `TestProcRulesSurviveDropCaches`).

| Access | Path | Why |
|---|---|---|
| RW dir | `dir(realpath(database.path))` (sqlite, not `:memory:`) | DB, `-wal`, `-shm`, `-journal` (SQLite follows a symlinked path); directory fsync. Warn if the path is relative or directly under `/` |
| RW dir | `realpath(files.dir)` (disk driver) | `.upload-*` temp, rename, `utimensat`, delete, orphan sweep listing |
| RW dir | `realpath(dir(audit.output))` (a regular file or not yet existing; not in `/dev` or `/proc`) | append, rotation (`file` → `file.1` …, delete). The directory, not the file's target: rotation renames the path's own entry |
| — | `audit.output` `stdout`/`/dev/stdout`, `stderr`/`/dev/stderr` | the stream itself (`audit.Stream`), never opened by path; a pipe, socket or device output is opened before the sandbox and never rotated: no rule |
| RO dir | `realpath(theme.assets_dir)` | `/branding/` (read and hashed per request) |
| RO file | `/etc/ssl/certs/ca-certificates.crt`, `/etc/pki/tls/certs/ca-bundle.crt`, `/etc/ssl/ca-bundle.pem`, `/etc/pki/tls/cacert.pem`, `/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem`, `/etc/ssl/cert.pem`, `$SSL_CERT_FILE` | Go's CA bundle list |
| RO dir | `/etc/ssl/certs`, `/etc/pki/tls/certs`, each `$SSL_CERT_DIR` entry | Go's CA directories |
| RO file | `/etc/resolv.conf`, `/etc/hosts`, `/etc/nsswitch.conf`, `/etc/services`, `/etc/protocols` | pure-Go resolver (re-read on change) |
| RO dir | the directory of each one's symlink target, unless it is the file's own, `/` or top-level | `/run/systemd/resolve`, `/run/NetworkManager`: replaced by rename. A rename-replace in `/etc` itself needs a restart (bare metal; container bind mounts never change that way) |
| RO dir + file | `/proc/self` (= `/proc/<pid>`), `/proc/stat` (`metrics.enabled`) | Prometheus process collector on every scrape |
| RO file | `/dev/urandom` (sqlite) | SQLite PRNG seed (normally before the sandbox) |
| bind TCP | the bound ports of the main and metrics listeners | (classic TCP; MPTCP sockets are refused by seccomp) |

RW = read file, list directory, write, truncate, create regular files, delete files
(renames only within a directory: `REFER` is never granted). RO = read file (+ list for
directories). Never granted: execute, make dir/symlink/device/fifo/socket, remove
directories, device `ioctl`, connect to pathname unix sockets.

Not on the list, on purpose: the config file, `*_file` secrets and the TLS cert/key (read
once before the sandbox). Before enforcing, the system CA pool and the local time zone are loaded
(`x509.SystemCertPool`, `time.Local`): Debian's `/etc/ssl/certs/*.pem` are symlinks into
`/usr/share`, and `/etc/localtime`/zoneinfo are read lazily. Go's cgroup-aware GOMAXPROCS
(1.25+) opens `cpu.max` (or v1's quota/period) once at startup and re-reads it through the
open descriptor, so it needs no rule. `crypto/rand` uses `getrandom(2)`. This list was
checked by tracing every e2e configuration plus a TLS/metrics/rotating-audit one under strace
(no path syscall outside it after enforcement). **When Hush starts opening a new file after
startup, add it here and to `sandbox.FromConfig`.**

### 2.7 Sessions, proxies, limits (modelled on Yopass)

* Session cookie `__Host-hush_session` over HTTPS (or `hush_session` on plain http):
  HMAC-signed `{sid, iss, sub, email, name, exp}`, HttpOnly, SameSite=Lax, Path=/.
  HTTPS is detected from `public_url`, or from `client_ip.proto_header` (default
  `X-Forwarded-Proto`; `Forwarded`'s `proto=` with `client_ip.header: Forwarded`) sent by a
  trusted proxy.
* Owner key = `hex(SHA-256(iss || 0x00 || sub))[0:32]`. Email is only for display, allow-lists
  and audit. Allow-lists compare ASCII case-insensitively (no Unicode folding).
* Logout and re-login store a `session-revoked` record (ID = sid, TTL = remaining
  session lifetime). Every request checks it; lookup errors fail closed.
* Session cookies are ignored when `Sec-Fetch-Site` is `cross-site`/`same-site` or `Origin` is
  foreign (except `/auth/callback`).
* **Client address.** `trusted_proxies` (IPs/CIDRs) lists the direct peers whose headers are
  believed; for every other peer the packet source is the client. `client_ip.header`
  (`HUSH_CLIENT_IP_HEADER`, default `X-Forwarded-For`) names the header, by kind:
  * list headers, `X-Forwarded-For` and `Forwarded` (RFC 7239, `for=`, quoted
    `"[2001:db8::1]:443"` accepted): walked right to left, skipping trusted hops; the first
    untrusted address is the client; a malformed hop (`unknown`, obfuscated `_x`, garbage) stops
    at the last address a trusted proxy vouched for;
  * single-value headers (any other name: `X-Real-IP`, `CF-Connecting-IP`, `True-Client-IP`,
    `Fastly-Client-IP`, ...): trimmed, port/brackets stripped; with several lines or a comma
    list the LAST value counts (the closest proxy's; earlier ones may be client-sent); an
    invalid value falls back to the peer (logged at Debug, sampled, never the value). The proxy
    must overwrite such a header.
  `client_ip.proto_header` (`HUSH_CLIENT_IP_PROTO_HEADER`) names the scheme header, believed
  only from trusted peers. Config checks: a valid header token; not `Host`, `Cookie`,
  `Authorization`, `Content-*` or a hop-by-hop header; a non-default header with empty
  `trusted_proxies` is a startup error (it would never be used, and trusting it from everyone
  would let clients pick their IP); `auth.mock` stays incompatible with `trusted_proxies`.
  Addresses are normalised (IPv4-mapped IPv6 → IPv4, zone dropped). The address is resolved
  once per request (stored in the request context) and used by the rate limiters (per client
  and per /48), per-token limits, byte quotas, the audit-flood limiter, audit/webhook `ip`
  (with `audit.log_ip`) and the access log. `X-Request-ID` is taken only from trusted peers.
  Connection caps work on the packet source; trusted proxies are exempt from the per-IP cap.
* **PROXY protocol** (`proxy_protocol:`, off by default; `internal/proxyprotocol`, parsing by
  `github.com/pires/go-proxyproto`). For L4 load balancers that add no HTTP headers (HAProxy
  `mode tcp`, AWS NLB, nginx `stream`, ...). Layering: TCP → connection caps → PROXY → TLS →
  HTTP; the metrics listener (`metrics.addr`) never speaks PROXY (`/metrics` on the main
  listener does, like every other path there).
  * Keys: `enabled` (false), `trusted` (load balancer IPs/CIDRs; required when enabled; the
    `trusted_proxies` breadth rules: IPv4 /8+, IPv6 /32+), `required` (true), `header_timeout`
    (5s; > 0 and ≤ `http.read_header_timeout`). Env: `HUSH_PROXY_PROTOCOL_ENABLED`,
    `_REQUIRED`, `_HEADER_TIMEOUT`, `_TRUSTED` (comma-separated). `auth.mock` refuses
    `enabled`. The startup line shows `proxy_protocol=on|off`.
  * Per connection, by TCP peer. **Peer in `trusted`:** a v1 or v2 header is honoured (with
    `required`, a connection without one is closed); the connection's address becomes the
    header's source; LOCAL (health checks), v1 `UNKNOWN` and non-TCP families keep the peer.
    **Any other peer:** the first bytes are checked for a PROXY signature (never parsed); one
    closes the connection (Debug log, sampled, no addresses); otherwise nothing changes.
  * The header is read lazily in the connection's goroutine (net/http asks for `RemoteAddr`
    first), never in `Accept`, under its own read deadline of `header_timeout`; the deadline
    the caller set (none at that point) is restored afterwards, so net/http's
    `read_header_timeout` and TLS handshake deadline apply unchanged after it. A silent or
    trickling sender is cut at `header_timeout` (also with `required: false`); a v1 line must
    arrive in one read. An untrusted peer's signature check runs under net/http's own deadline.
    Malformed, oversized (v1 > 107 bytes, v2 > 4 KiB), truncated headers, malformed TLVs:
    closed with an RST, no response.
  * The header's address is `r.RemoteAddr`, so `trusted_proxies` + `client_ip.header` apply on
    top (CDN → NLB → Hush: list the CDN ranges in `trusted_proxies`), and with them rate
    limits, quotas, audit/webhook `ip`, the access log and `X-Request-ID` trust.
  * Connection caps: `trusted` load balancers are exempt from `max_connections_per_ip` (like
    trusted proxies). Once the header is read, the connection is moved to the client's per-IP
    count (`connlimit.Rekey`); over the cap it is closed. Eviction at `max_connections` looks
    at the TCP peer: load balancers' connections go last, as trusted proxies' do.
  * v2 `PP2_TYPE_SSL` from a trusted balancer with the client-SSL flag (a well-formed TLV: the
    TLS version sub-TLV is mandatory then) counts as HTTPS for secure cookies and HSTS, like a
    trusted `proto_header` saying `https`.
* Rate limits (per client: IPv4 address or IPv6 /64; all clients of one IPv6 /48, and with
  `rate_limit.aggregate_ipv4` one IPv4 /24, share `prefix_multiplier` clients' budget; at most
  `max_tracked_clients` buckets, least recently seen evicted):
  * `per_minute`/`burst`: every non-GET `/api/*` and `/auth/*` call, any call carrying
    `Authorization`, `/auth/login` and `/auth/callback`, applied before CSRF and auth checks;
    rejected `require_for_all` calls are charged too.
  * `requests_per_minute`/`requests_burst` (600/120): every `/api/*` and `/auth/*` request.
    `/healthz` and `/readyz` count only for clients that are neither loopback nor trusted proxies;
    static files never count.
  * Each API token has its own budget (`rate_limit.tokens.<name>`, default `per_minute`/`burst`);
    refusals are audited as `access.denied` with `reason: token_rate_limited` and the token name.
  * 429 responses carry `Retry-After` = seconds until the next token (rounded up, ≥ 1).
  * The rate limiter runs before deadlines, CSRF and auth, so a refused flood request costs
    no timers and no session work. Buckets live in 64 locked shards (each its own LRU, evicted
    buckets reused) once `max_tracked_clients` ≥ 4096.
* `limits.max_concurrent_transfers_per_ip` (8): simultaneous uploads+downloads per client
  (429 `rate_limited`, `Retry-After: 5`); `limits.min_transfer_bytes_per_sec` (1024): a transfer
  averaging less after 30 s is cut off.
* I/O deadlines (`http.*`): API calls read `api_read_timeout` (30 s) and write
  `api_write_timeout` (60 s); file transfers `transfer_idle_timeout` (60 s) without progress.
  `/api/config` reports `timeouts: {apiMs, transferIdleMs}` so clients wait longer.
  HTTP/2 requests use the handler's own timers (stopped when it returns; on expiry a past
  deadline resets the stream) instead of `ResponseController` deadlines, whose per-stream
  timers Go's HTTP/2 server leaves running for streams a client already reset (rapid reset).
  `http.max_concurrent_streams` (100) caps streams per HTTP/2 connection.
* A one-time open whose store write has an unknown outcome (connection lost after sending)
  answers 503 `outcome_unknown` and is never retried.
* `policy.prefetch_secret: false` makes `GET /api/secrets/{id}` answer 404 for every ID.
* Connections: `http.max_connections` (2048, clamped below RLIMIT_NOFILE) and
  `http.max_connections_per_ip` (64; trusted proxies and PROXY protocol load balancers exempt,
  a PROXY client counted under its own address). At `max_connections` the
  keep-alive connection idle longest (≥ 1 s; trusted proxies' and load balancers' last) is closed to admit the new
  one, so idle sockets cannot lock users out; `http.idle_timeout` stays 10m (it must exceed
  browser and proxy idle times). Otherwise, and over the per-IP cap, the new connection is
  closed at accept.
* Secret size: `limits.max_secret_bytes` (1 MiB) for signed-in creators, API tokens and
  replies to a request (a responder is usually signed out, but the requester invited them);
  `limits.max_secret_bytes_anonymous` (64 KiB, lowered to `max_secret_bytes` if larger) for
  signed-out creators. Over it: 413 `too_large` (the request body limit follows the same
  limit; a declared `Content-Length` over the body limit is refused unread and the connection
  closed). `/api/config` reports the limit that applies (§2.1).
* Quotas (`limits.*`, 0 = off): `max_total_bytes` (a store counter of every secret's bytes:
  its decoded envelope plus its declared file size; reserved at create, released on
  burn/revoke/expiry, re-derived hourly by the sweeper from all secret records, expired-but-
  unswept ones included, the stored files and pending uploads) → 507 `storage_full`;
  `bytes_per_ip_per_hour` (1 GiB; the same bytes per client and, separately, per owner/API
  token, fixed one-hour window, keyed by HMAC) → 429 `quota_exceeded`; `max_live_secrets_per_owner`
  (1000) / `max_live_requests_per_owner` (100) → 429 `quota_exceeded`; `files.min_free_bytes`
  (1 GiB, disk driver, statfs) → 507.
* Mail: `smtp.max_per_minute` (60) globally; notification mails at most 50 per address per
  24 h; code mails 10 per address and 100 per sender per 24 h. Over a budget mail is dropped
  and counted (`hush_email_deliveries_total{outcome="dropped"}`).
* Metrics labels are bounded: methods map to GET/HEAD/POST/PUT/DELETE/OTHER, routes to
  their patterns. Raw secret/request IDs and tokens never appear in metrics, logs, the audit
  log or webhooks (fingerprints only).

### 2.8 HTTP caching (works behind Varnish or a CDN)

| Response | `Cache-Control` | Validators |
|---|---|---|
| `/assets/*` (content-hashed) | `public, max-age=31536000, immutable` | ETag per encoding, `Vary: Accept-Encoding` (also on 304) |
| `index.html` and SPA routes | `no-cache` (+ `CDN-Cache-Control`/`Surrogate-Control: max-age=N` with `http.html_cdn_max_age`) | ETag |
| Other embedded files (`/favicon.svg`) | `public, no-cache` | ETag |
| `/branding/*?v=<current hash>` | `public, max-age=31536000, immutable` | ETag |
| `/branding/*` otherwise | `public, no-cache` (or `max-age=theme.assets_max_age`) | ETag (content hash) |
| `/api/*`, `/auth/*` (downloads included) | `no-store, no-transform` | — |
| `/healthz`, `/readyz` | `no-store` | — |
| Any other status ≥ 300 except 304 | `no-store` unless the handler set a policy | — |

The SPA shell is the same bytes for every user. A cacheable response never carries
`Set-Cookie`; if one would, it is downgraded to `private, no-store` and a warning is logged once.

### 2.9 Security headers

Every response: `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`,
`Referrer-Policy: no-referrer`, `Cross-Origin-Opener-Policy: same-origin`,
`Cross-Origin-Resource-Policy: same-origin`, `Cross-Origin-Embedder-Policy: require-corp`
(`credentialless` when `theme.logo_url`/`favicon_url` are on another host),
`Origin-Agent-Cluster: ?1`, `X-Permitted-Cross-Domain-Policies: none`,
`X-DNS-Prefetch-Control: off`, and a Permissions-Policy denying every powerful feature except
`clipboard-write=(self)`. HSTS (`max-age=63072000`, `includeSubDomains` unless
`http.hsts_include_subdomains: false`, `preload` with `http.hsts_preload`) is sent only for an
https `public_url` on requests that arrived over TLS or from a trusted proxy reporting https.

CSP: the SPA shell gets `default-src 'self'; script-src 'self'; style-src 'self'` (+ hashes of any
inline `<style>`; never `'unsafe-inline'`), `img-src 'self' data: blob:` (+ external logo/favicon
hosts), `font-src 'self'`, `object-src 'none'; base-uri 'none'; frame-ancestors 'none'`,
`form-action 'self'` (+ the OIDC issuer's origin), `require-trusted-types-for 'script';
trusted-types 'none'`, and `upgrade-insecure-requests` on https. Every non-HTML response (API,
`/auth` JSON and redirects, downloads, health, assets, errors) gets
`default-src 'none'; frame-ancestors 'none'; sandbox`; `/branding/*` gets
`default-src 'none'; style-src 'unsafe-inline'; img-src 'self' data:; frame-ancestors 'none'; sandbox`
plus `Content-Disposition: inline`, so an operator SVG opened directly can't run script.
`http.csp_report_uri` adds `report-uri`/`report-to` and `Reporting-Endpoints`, but only to
responses whose URL carries no ID: a violation report's `document-uri` is the page URL, and on
`/s/<id>`, `/r/<id>`, `/inbox/<id>` or `/api/(me/)?(secrets|requests)/<id>` that ID is a bearer
capability that must not reach a (often third-party) report collector. Those paths, and any
unknown path, get the same policy without the reporting directives; Trusted Types violations
caused by browser extensions are routine, so reports would otherwise leak IDs regularly.
`/auth/logout` sends `Clear-Site-Data: "cache", "cookies"` (never `"storage"`: localStorage
holds request keys and receipts). The metrics listener sends `nosniff`, `no-store` and
`default-src 'none'; frame-ancestors 'none'`.

Limitation: errors that net/http writes before any handler runs (400 for a malformed request,
431 for oversized headers) carry none of these headers; they have no body worth protecting.

### 2.10 File storage (`internal/blob`)

**Layout.** A secret's encrypted file is stored under a keyed name, never under its ID (an ID
is enough to burn a one-time secret, so whoever can merely list the files, e.g. a backup tool,
S3 access logs or a broad `ListBucket` policy, must not learn IDs):
`name = "f." + lowercase hex(HMAC-SHA256(key, "hush-blob-v1\x00" + id))` (66 characters).
Disk: `<files.dir>/<name>`, written to a `.upload-*` temp file and renamed into place. S3:
`<files.s3.prefix><name>`. `.` never occurs in an ID (`^[A-Za-z0-9_-]{8,64}$`), so keyed names
and legacy names (the ID itself, see migration) cannot collide. Callers (`internal/server`)
address files by ID only; the drivers map IDs to names.

**Naming key.** 32 random bytes, generated on first start and kept in the record store as the
internal record `meta/blob-name-key` (Redis: `<prefix>rec:meta:blob-name-key`, no TTL, not in the
expiry index; never returned by Sweep or ListByOwner, not counted by quotas or metrics). Every
instance on the same database shares it; get-or-create is race-safe (create; if it exists, read
it). It is loaded at startup, before serving, retried within `startup_timeout` like the other
backends. With `database.driver: memory` it lives as long as the process (as the records do).
There is no config key. Restoring the files without the database leaves them unusable, as
before (their records were needed anyway).

**Expiry kept with the file.** A keyed name cannot be mapped back to its record, so each file
carries its record's expiry (for a request reply waiting for its file: the reply's full expiry,
which `finishUpload` restores). Disk: the file's modification time, set before the rename, so
the name never appears without it. S3: user metadata `X-Amz-Meta-Hush-Expires` (RFC 3339 UTC).
A secret's expiry never grows after its upload (quarantine only shortens it, and the sweeper
then deletes the file), so the stored value is an upper bound of the record's lifetime.

**Deletes.** Record-driven deletes (one-time download, revoke, cancel, the expiry sweep, a failed
upload, the reopen of an unfinished reply) know the ID and delete exactly (both the keyed and
the legacy name).

**Orphan sweep** (hourly, and once at startup, bounded by `maxBlobScan`): a keyed file is
deleted when its stored expiry plus the grace period (1 h) has passed, or, when the expiry is
missing or unparsable (S3), when the object is older than `limits.max_expiry` plus grace. The
stored expiry wins over the current `max_expiry`, so lowering it never deletes live files. S3
needs one HEAD per listed object. Abandoned `.upload-*` temp files older than the grace period
are removed. The total-bytes re-derivation counts keyed files by their stored size (on disk,
skipping those whose stored expiry has passed) plus pending reservations.

**Migration** of files stored before keyed naming (legacy names = IDs): `Get` falls back to the
legacy name when the keyed one is missing (and checks the keyed name once more, in case a
migration moved it meanwhile); `Delete` removes both. The orphan sweep (so: at startup and
hourly) migrates each legacy file: if its secret record exists, it is moved to its keyed name
with the record's expiry (disk: `Chtimes` then `os.Rename`; S3: `CopyObject` with the metadata,
then the old object is deleted); otherwise, once older than the grace period, it is deleted as
an orphan. A run migrates at most 10 000 files, is idempotent and safe with several instances at
once (a file deleted or moved meanwhile is skipped), and logs one summary line with counts only
(`blob maintenance migrated=… legacyOrphansDeleted=… expiredDeleted=… failed=…`), never IDs or
names. Once no legacy files remain, the fallback only costs extra lookups on a miss.

Logs about files use `events.Fingerprint(id)` as everywhere else; errors from the drivers have
stored names replaced by `<file>`.

## 3. Frontend routes

| Route | Page |
|---|---|
| `/` | Create secret (Text / File tabs, expiry, one-time, password, "share key separately") → result card with link, copy, QR-less, receipt link |
| `/s/:id` | Open secret — status first, explicit **Reveal** button (protects against link-preview bots), password/key prompt, text view w/ copy or streaming file download with progress |
| `/receipt` | Receipt (token in fragment) — status timeline, revoke button |
| `/request` | Create a secret request → responder link; list of requests stored in this browser; export/import |
| `/r/:id` | Respond to a request (fragment: key fingerprint [+ label key]) |
| `/inbox/:id` | Retrieve a request's response (private key from localStorage only) |
| `/dashboard` | My secrets & requests (when logged in) |

## 4. Events (audit log + webhooks + metrics)

Every lifecycle action goes through one event bus.

| Event | Audit | Webhook |
|---|---|---|
| `secret.created` | ✓ | ✓ |
| `secret.file_uploaded` | ✓ | |
| `secret.viewed` | ✓ | ✓ |
| `secret.deleted` (`reason`: burned / revoked / expired) | ✓ | ✓ |
| `receipt.viewed` | ✓ | |
| `request.created` / `request.fulfilled` / `request.cancelled` / `request.expired` | ✓ | ✓ |
| `request.reopened` (`reason`: `reply_upload_timeout`, §2.4) | ✓ | ✓ |
| `request.key_replaced` | ✓ | |
| `secret.code_requested` / `secret.code_verified` / `secret.code_failed` / `secret.code_locked` | ✓ | |
| `auth.login` / `auth.login_denied` / `auth.logout` | ✓ | |
| `access.denied` | ✓ | |
| `audit.suppressed` (`suppressed`: count, `window`: `1m`; denial events over the per-client limit, or under `ip: "*"` over the global cap of 200/s, burst 2000, or beyond `max_tracked_clients`) | ✓ | |

**Audit line schema, version 1** (NDJSON, one object per line):
`{"v":1,"time":"2026-12-05T12:43:01.5Z","event":"secret.viewed","actor":"a@b.c","ip":"203.0.113.7","userAgent":"…","secretFingerprint":"3f2a9c01b7de","requestFingerprint":"…","details":{…}}`

| Field | |
|---|---|
| `v` | schema version (integer). Bumped only when a field is renamed or removed or changes meaning; new fields and event types may appear in any version. |
| `time` | RFC 3339, UTC |
| `event` | the event type above |
| `actor` | email of the signed-in user (or the code-verified recipient of a restricted secret; the same actor on `secret.viewed` and the following `secret.deleted`), `service:<token name>`, `anonymous` or `system` (sweeper) |
| `ip` | client address (`trusted_proxies` aware); omitted with `audit.log_ip: false` |
| `userAgent` | clipped to 256 bytes |
| `secretFingerprint`, `requestFingerprint` | `hex(SHA-256(id))[:12]`. Raw secret and request IDs are bearer capabilities and never appear in the audit log, webhooks, operational logs or metrics. |
| `details` | event-specific: e.g. `oneTime`, `hasFile`, `fileSize`, `expiresAt`, `reason`, `restricted`, `accessMethod`, `path` (IDs replaced by `~<fingerprint>`); strings clipped to 256 bytes |

Webhook delivery: `POST` JSON
`{"id":"evt_...","type":"secret.viewed","createdAt":"...","data":{"actor":"…","secretFingerprint":"…","requestFingerprint":"…", …details}}`
(no ciphertext; event details never override the reserved keys `actor`, the fingerprints, `id`,
`type`, `time`, `createdAt`) with headers
`Hush-Webhook-Id`, `Hush-Webhook-Timestamp` (unix seconds) and
`Hush-Webhook-Signature: v1=<hex HMAC-SHA256(secret, id + "." + timestamp + "." + body)>`.
Retries after 1 s, 5 s, 30 s and 2 min (±20 % jitter). `webhooks[].url` must not contain
credentials (`user:pass@`; use the signature or a query token). Operational logs name a hook by
`webhooks[].name` (default `webhook-<index>`) and `scheme://host` only, never its path or query
(Slack, Discord and Teams keep their secret in the path), and summarise failures in one line per
hook per minute (retried / failed / dropped counts, last status and error).

Audit lines to `stdout`/`stderr` are written in batches (flushed after 2 ms or 256 KiB, and on
shutdown); a file `audit.output` is written synchronously.

**Operational log** (stderr): `log_level`; `log_format: text` (key=value) or `json` (one object
per line), env `HUSH_LOG_FORMAT`; timestamps UTC. The access line (`msg=http`, Debug) has
`method`, `route` (the pattern, never the path or query), `status` (499 = client closed),
`dur`, `bytes`, `request_id`, and `ip` only with `audit.log_ip`. Outage errors ("store
unavailable", session revocation lookups, Redis client messages) are sampled: one line per
interval with a `suppressed` count. net/http's accept errors are Warn, TLS handshake noise Debug.
A panic is logged with its stack; once a response has started the connection is aborted instead
of appending an error to the body.

## 4. Yopass parity features (contract for the parity round)

Mirrors Yopass behaviour unless noted. Every new config key is optional and off by default
unless stated. Unknown keys are rejected (strict YAML).

### 4.1 Config additions

```yaml
links_url: https://read.example.com   # base for generated share links (split deployments; Yopass --public-url).
                                      # Default: public_url, else the browser origin.
tls: { cert: /path/cert.pem, key: /path/key.pem }   # built-in HTTPS (both or neither)

policy:
  min_expiry: 1m            # custom expiry lower bound (inclusive)
  force_expiry: 0           # if set: every secret/upload/request must use exactly this (400 "Expiration does not match server policy")
  default_one_time: true    # UI default
  force_one_time: false     # server rejects oneTime=false (400)
  force_generated_key: false  # UI hides the password field (key is always generated)
  default_read_receipt: true  # used when "receipt" is omitted on create; UI checkbox default
  disable_one_click_link: false  # UI never shows the combined link (link and key shown separately)

ui:
  help_page: true           # /help page + nav link (Yopass --disable-features hides it)
  theme_switcher: true      # light/dark toggle (false: always theme.mode)
  language_switcher: true
  hide_app_name: false      # navbar shows only the logo
  privacy_notice_url: ""    # footer links
  imprint_url: ""

auth:
  require_for_all: false    # sign-in for every user operation except answering a request (implies require_for_create)
  api_tokens: ["cmdb:<secret ≥16 chars>"]   # machine clients; needs require_for_create or require_for_all
  logout_redirect: false    # RP-initiated logout via end_session_endpoint (startup fails if the IdP has none)

restricted_recipients:
  enabled: false            # needs auth.enabled, a fixed auth.session_key and verified emails (require_verified_email true)
  email_codes: false        # needs enabled + smtp + auth.allowed_domains

smtp:                       # setting host enables email notifications; needs auth + fixed session_key + verified emails
  host: smtp.example.com
  port: 0                   # default by tls mode: starttls 587, implicit 465, none 25
  user: ""
  password: ""
  from: hush@example.com    # required with host
  tls: starttls             # starttls | implicit | none

requests:
  max_note_length: 1000     # plaintext chars; 0 disables notes, max 10000
  max_label_length: 100     # plaintext chars, 1-1000
  reply_upload_window: 1h   # a file reply must finish uploading within this (§2.4), (0, limits.max_expiry]

log_format: text            # text | json (env HUSH_LOG_FORMAT); operational log on stderr, UTC
webhooks:
  - name: ops               # optional label for logs (1-64 of A-Z a-z 0-9 . _ -); default webhook-<index>
    url: https://…          # no user:password@ (refused)
```

`hush -health-check [-config f]` loads the config, pings the store, checks the file store (disk
writable / S3 bucket reachable) and exits 0/1 (Docker HEALTHCHECK on distroless).

### 4.2 `GET /api/config` additions

```jsonc
{ "linksUrl": "https://read.example.com" | null,
  "policy": { "minExpiry": 60, "forceExpiry": 86400 | null, "defaultOneTime": true, "forceOneTime": false,
              "forceGeneratedKey": false, "defaultReadReceipt": true, "disableOneClickLink": false },
  "ui": { "helpPage": true, "themeSwitcher": true, "languageSwitcher": true, "hideAppName": false,
          "privacyNoticeUrl": null, "imprintUrl": null },
  "auth": { ..., "requireForAll": false, "logoutRedirect": false },
  "features": { ..., "restrictedRecipients": false, "emailCodes": false, "notifications": false,
                "maxNoteLength": 1000, "maxLabelLength": 100 },
  "user": { "email", "name", "emailVerified": true } | null }
```

### 4.3 Identities

* Session user: as §2.7, plus `emailVerified` (recorded at login: email_verified or the
  configured claim). Sessions from before this change count as unverified.
* API token: `Authorization: Bearer <secret>`. Matched in constant time against
  `sha256(secret)`. Identity = `{ID: "service:<name>", Email: "", service: true}`, audit actor `service:<name>`.
  Valid only for: `POST /api/secrets`, `PUT /api/secrets/{id}/file`, `POST /api/requests`,
  the receipt endpoint, and (with require_for_all) status/open of secrets *without* requireAuth or
  recipient. Allow-lists don't apply. A bad bearer token → 401 even where anonymous access is allowed.
  The CSRF header is still required.
* `require_for_all`: 401 `unauthorized` for anonymous callers on every `/api/*` route except
  `GET /api/config`, `GET /api/me`, `GET /api/requests/{id}`, `POST /api/requests/{id}/response`
  and the upload for that response (upload token).

### 4.4 Secret create additions (`POST /api/secrets`)

```jsonc
{ ...,
  "receipt": true,          // omitted → policy.default_read_receipt; false → receiptToken null (no tracking)
  "requireAuth": false,     // opening needs a signed-in, allow-listed user
  "recipient": "bob@example.com",   // restricted recipient (needs session user or API token)
  "notify": false,          // email me on first view (session users with verified email only; forces a receipt)
  "notifyLabel": "Prod DB"  // ≤100 chars, only in the mail; stored encrypted
}
// 201 adds: "restricted": true|false
```
Validation, each failing with 400 `bad_request` unless noted:
* `recipient`: feature off; anonymous caller (401); not ASCII; has spaces or control chars; no single `@`.
  Also failing: outside the allow-lists, unless email_codes is on.
* `notify`: SMTP off; not a session user; email not verified.
* `force_one_time` and `force_expiry` violations.
* `requireAuth` when auth is disabled.

Stored PII (recipient, sender email for restricted, notify email + label) is AES-256-GCM-encrypted.
The key is `HKDF-SHA256(session_key, salt "hush/v1", info "pii " + kind + " " + id)`, so it is
bound to the record. If it can't be decrypted → fail closed (nobody can open; notification skipped).

`GET /api/secrets/{id}` adds `"requireAuth": bool, "restricted": bool` (never the address).

### 4.5 Opening restricted / auth-required secrets

Checked in `open` *before* anything is consumed. A refusal never burns.
* `require_for_all` or `requireAuth`, with no session → 401 `unauthorized`.
* restricted, no session and no code grant → 401 `recipient_required`.
* restricted, and the session is neither recipient nor sender → 403 `not_recipient`.
  The recipient matches when the session email equals it (ASCII case-insensitive) **and**
  `emailVerified` is true.
* Multi-view restricted: the first recipient subject to open is pinned. Later views must come from
  that subject; another account with the same email gets 403.
* The sender (OwnerID) may open; this counts as a view. API tokens can never open restricted or
  requireAuth secrets.
* The receipt gains `"viewerEmail"` (first view of a restricted secret) and `"accessMethod": "oidc"|"email_code"|null`.
  The `secret.viewed` webhook/audit data carries `userEmail` + `accessMethod` for restricted secrets.

**Email codes** (only for recipients outside `allowed_domains`):
* `POST /api/secrets/{id}/code {"email"}` → always 202 (same answer whether or not it matches).
  A code is mailed only when the email is the recipient and outside the allowed domains.
  - 6 digits, valid 10 min, single use; a new code replaces the old one.
  - At most 3 per 10 min and 10 per secret lifetime; beyond that, silently not sent.
* `POST /api/secrets/{id}/code/verify {"email","code"}` → 204 + cookie `hush_grant_<id>`.
  - Cookie: signed `{secretId, email, exp}`, Path=`/api/secrets/<id>`, HttpOnly, SameSite=Strict,
    Secure as sessions, 15 min.
  - Wrong code → 403 `invalid_code`. Only guesses with the right email count. After 5 wrong guesses
    the code is burned. Every code-related failure is indistinguishable apart from the count.
* The grant satisfies the recipient check for that one secret (accessMethod `email_code`).
* Audit events: `secret.code_requested`, `secret.code_verified`, `secret.code_failed`.

### 4.6 Email notifications

* Background queue. Up to 3 attempts with backoff, but only on connect, TLS or 4xx failures.
* Metric `hush_email_deliveries_total{event,outcome}` with outcome `sent|failed|dropped`.
* No plaintext fallback when TLS fails.
* Secret viewed: one mail on the **first** view only, to the creator's verified email. Not sent when
  the viewer is the creator.
* Request fulfilled: `POST /api/requests` gains `"notify": bool` (same rules); one mail on fulfilment.
* Mail is plain text, subject `"<appName>: your secret was viewed"` / `"...: your request was answered"`.
  - Body: label (if any), kind, one-time, created/viewed times, an opaque ID (`hex(sha256(id))[:12]`),
    and `links_url || public_url`.
  - **Never** a secret link, key, viewer IP or secret ID.
* The stored address and label are deleted on first view or fulfilment, whether or not sending worked.

### 4.7 Secret request additions

* `POST /api/requests` gains `"note": "<b64u envelope sealed with labelKey>"`. The server caps the
  encrypted size at `4 * max_note_length + 512` bytes. 400 if notes are disabled and one is sent.
  `GET /api/requests/{id}` returns `note` (opaque) alongside `label`.
* `PUT /api/requests/{id}/key {"publicKey"}` with `X-Request-Token`:
  - replaces the public key while `open` and increments `keyVersion` (atomically) → 204;
  - not open → 409 `conflict`.
  The old fingerprint links stop verifying (by design). A responder who fetched the old key and
  replies with the old `keyVersion` gets 412 `key_changed`; the request stays open (§2.4).
* Label: `requests.max_label_length` (default 100 characters, 1–1000) caps the label envelope at
  `4 * max_label_length + 512` bytes; `GET /api/config` reports it as
  `features.maxLabelLength`. Request links always carry the `labelKey`; with no label the client
  seals an empty string, which the server accepts.
* On fulfilment the server deletes the stored label and note ciphertext (Yopass does the same).
* UI (§1.4 page `/request`):
  - Statuses: "Awaiting secret", "Secret provided", "Collected", "Expired", "Revoked".
  - Actions per request: Copy link, Revoke, Replace key pair, Export.
  - List-level actions: Import, "Clear collected", "Purge all". Purge revokes every active request
    on the server and wipes local keys, but keeps entries whose revocation failed.
  - The nav "Requests" link shows a badge counting local requests with a reply waiting.

### 4.8 Receipts in this browser

The creator's browser keeps `localStorage["hush:receipt:{secretId}"] = {"v":1,"secretId","token",
"createdAt","expiresAt","oneTime","hasFile"}` (same trust boundary as request keys). Page `/receipts` lists
them with live status, plus Open tracking page, Forget, and "Clear finished" (burned/expired/revoked/gone).

### 4.9 Logout with `logout_redirect`

`POST /auth/logout` (fetch with `X-Hush-Client`) answers `200 {"redirect": "<url>", "revoked": true}`.
`revoked` is `false` (and the header `X-Hush-Revocation: failed` is set, on form posts too) when
the server-side revocation of the session could not be stored: the cookie is cleared in this
browser, but a copy of it stays valid until the session would have expired, and the UI says so.
The revocation runs detached from the request, so a client that gives up can't cancel it. The URL is
`end_session_endpoint?client_id=…&post_logout_redirect_uri=<public_url>/`, or `"/"` when the option
is off. Form posts keep the 303. The mock IdP implements `end_session_endpoint` (it clears nothing
and redirects back).

### 4.10 Help page

`/help` explains, in plain language:
* how E2E encryption works and what the server sees;
* one-time vs multi-view;
* passwords;
* receipts, requests and restricted recipients;
* the limits (malicious JS, length leak).

Hidden when `ui.help_page: false`.

### 4.11 CLI (`cmd/hush-cli`, binary `hush-cli`)

* `hush-cli send [flags] < secret`, or `hush-cli send --file path`. Prints the share link on stdout,
  and the tracking link on stderr when a receipt exists.
  - Flags: `--url` (public base, required), `--api` (default `--url`), `--api-token`,
    `--expiration` (1h, 1d, 1w, 90d, combos), `--one-time` (default true), `--password-stdin`
    or env `HUSH_PASSWORD`, `--separate-key` (prints the link and key on separate lines),
    `--recipient`, `--receipt` (default server policy), `--note` (file note).
  - Checks `/api/config` limits before uploading.
  - With `--recipient`: refuses if the server didn't answer `restricted:true`, and revokes the
    secret via its receipt token.
* `hush-cli open <link> [--key K] [--password-stdin] [-o out]` decrypts to stdout, or for files to
  `-o` or the original name (refusing to overwrite unless `--force`). It never decrypts into a path
  with directory components taken from the server/metadata. The temporary file is created in the
  destination directory before the secret is opened, so an unwritable destination fails without
  burning anything; errors after the burn say whether the secret was destroyed.
* Uploads (`send --file`, `respond --file`) are retried with the same upload token after network
  errors, 429/502/503/504 and `upload_in_progress` (honouring `Retry-After`); `already_uploaded`
  on a retry counts as success. A request in state `fulfilling` is reported as "the reply is
  still being uploaded" (`request status`, `--wait` keeps waiting; `request fetch` exits 5).
* Exit codes: 0 ok, 1 usage/local, 2 server/network, 3 decryption or access refused, 4 request
  closed, 5 no reply yet (or still uploading), 130 interrupted (Ctrl-C).
* Config file `~/.config/hush/config.yaml` (keys: url, api, api-token, expiration, one-time).
  Flags override env `HUSH_*`, which overrides the file.
* Crypto is byte-compatible with §1 (Go implementation in `internal/hushcrypto`, cross-tested with
  vectors produced by the TypeScript implementation and by e2e: CLI → browser and browser → CLI).

### 4.12 i18n

All UI strings are externalised (no runtime dependency beyond a tiny in-house `t()`; no
`eval`/inline scripts, CSP unchanged). The UI ships `en` (default) and `de`.
* The language is detected from `navigator.languages`; the switcher choice persists in
  `localStorage["hush:lang"]`.
* `<html lang>` is updated.
* Server-rendered pages (sign-in failure) stay English, as in Yopass.
