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

### 1.2 Envelope (the `ciphertext` field of a secret, max `limits.max_secret_bytes` after decoding)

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
A request reply (§1.4 "Reply authorisation") adds `"replyMac": "<b64u 32 bytes>"` as the last
key of either payload.

**Reading decrypted JSON.** Every JSON document a client decrypts or imports (secret payloads,
file metadata, request label and note tags, request key files) is read by the same rules in the
web app (`web/src/crypto/strictjson.ts`) and the CLI (`internal/hushcrypto/strictjson.go`), so
both accept exactly the same inputs:
* valid UTF-8, a byte order mark refused (web: `TextDecoder("utf-8", {fatal: true, ignoreBOM: true})`
  then `JSON.parse`; Go: `utf8.Valid`, then the decoder) and, in text the web parses, no lone
  UTF-16 surrogate;
* exactly one JSON value with nothing but whitespace after it;
* at most 64 nested arrays and objects;
* no object, at any depth, with two member names that are equal after folding each code point
  to its simple lowercase mapping (Go `strings.ToLower`; the web maps per code point, U+0130 to
  `i`, and keeps characters whose lowercase is longer): exact duplicates, which `JSON.parse`
  would resolve silently to the last one, and case variants, which Go's struct decoding would
  match.
Member names are then matched exactly. `testdata/strict-json.json` holds the cases (valid,
duplicate, case variant, nested, invalid UTF-8, BOM, trailing data, depth) both
implementations are tested against.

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
  Responder link: `/r/{id}#{fp}.{b64u(labelKey)}`. Every request has a `labelKey`; a link
  without it is refused before anything is fetched (there is no reply token without it).

**Responder**
0. Derive the reply token from the link's `labelKey` (below) and send it as `X-Reply-Token` on
   `GET /api/requests/{id}` and `POST …/response`.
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
6. The reply is a normal secret (§1.2) with link key `K`, whose payload ends with the reply MAC
   (below).

**Requester** recomputes `ssEC` from `ecPriv` and `ephPubRaw`, and `ssPQ = ML-KEM.Decaps(pqDK, pqCT)`,
then derives `K` the same way. A tampered `pqCT` yields a different `ssPQ` (implicit rejection),
so AES-GCM fails. It then checks the reply MAC (below) and refuses the reply without showing or
saving anything if it is missing or wrong.

**Reply authorisation**
The request ID alone must not be enough to answer: IDs can leak (proxy and access logs, a
`Referer`, a screenshot of the address bar) where the fragment does not, and the public key is
not secret. Without this, anyone who learned the ID could read the public key, reply first with a
secret of their choosing (which the requester would accept as genuine) and lock the real
responder out with 409. Both keys below come from the `labelKey`, which only the link's fragment
carries:
```
replyToken    = HKDF-SHA256(ikm = labelKey, salt = utf8("hush/v1"), info = utf8("hush/request/reply-token/v1"), L = 32)
replyVerifier = SHA-256(replyToken)
replyMacKey   = HKDF-SHA256(ikm = labelKey, salt = utf8("hush/v1"), info = utf8("hush/request/reply-mac/v1"),   L = 32)
replyMac      = HMAC-SHA256(replyMacKey, utf8(requestId) || 0x00 || responseKeyMaterial)
```
* **Token (server check).** The requester sends only `replyVerifier` (b64u, required) on
  create; the server stores it with the request. The responder sends `b64u(replyToken)` in the
  `X-Reply-Token` header (never in a URL) on `GET /api/requests/{id}` and
  `POST /api/requests/{id}/response`. The server hashes the header and compares it with the
  stored verifier in constant time; a missing, malformed or wrong token gets exactly the 404
  `not_found` of a request that does not exist (same body), so the routes reveal nothing about an
  ID to someone without the link. The reply's file upload and "Start over" need no reply token:
  they are authorised by the upload token, which only the POST that carried the reply token
  returned. The token is never logged; it is a 256-bit value, so the routes keep their rate
  limits as before.
* **MAC (requester check, defence in depth).** The responder puts `b64u(replyMac)` into the
  reply's payload (§1.2, key `replyMac`, last). `responseKeyMaterial` fixes `K` (the combiner's
  salt includes it), so the MAC binds the reply's whole content, encrypted under `K`, to this
  request and to someone who held the link. It covers a server that skips the token check, or
  that stores a secret of its own as the reply. The web inbox and `hush-cli request fetch` refuse
  a reply whose MAC is missing, malformed or wrong ("this reply can't be verified"); a one-time
  reply is gone from the server by then, and nothing of it is shown or saved.
* **Key replacement** (§4.7) replaces only the public key: the `labelKey`, so the token and the
  verifier, stay the same, and the new link differs only in its fingerprint. Whoever holds the old
  link therefore still has a valid token; honest clients refuse to encrypt to the new key under
  the old fingerprint. To shut a link out entirely, revoke the request and create a new one.
  The requester's own read of the request (to check a replacement that lost its answer) uses
  the token from its stored `labelKey`.
* **Threat model.** Someone with only the ID: 404 on both routes, can't reply. Someone with the
  whole link: can reply, as intended (the link is the capability). The server: can still
  withhold or delete a reply, but can't make a forged one pass the requester's MAC check without
  the `labelKey`, which it never sees.
* Vectors: `testdata/reply-auth-vectors.json` (written by Go, checked by Go and the web);
  `cmd/hush-cli/testdata/browser-request-v2.json` and `cli-request-texts.json` carry each client's
  token, verifier and a reply it sealed, which the other client opens and verifies.

**Label and note**
The requester seals both with one fresh 32-byte `labelKey` that only travels in the responder
link (`#{fp}.{b64u(labelKey)}`). Each is a password-less envelope (§1.1) of a text payload that
names its field, and the label says whether a note exists:
```
label: {"v":1,"type":"text","text":"…","field":"label","hasNote":true|false}   (always sealed, even "")
note:  {"v":1,"type":"text","text":"…","field":"note"}                         (only when non-empty)
```
Keys in this order (JSON.stringify; the CLI writes the same bytes). The responder (web and
`hush-cli respond`) shows the form only when the label is present and opens with the link's key,
each text carries the `field` it is sent as (so the server can't swap them), and a note is
present exactly when `hasNote` says so (so it can't drop or add one). Anything else, including a
payload without `field`, is refused before anything is shown or sent. Fixtures pinning the format
across both clients: `cmd/hush-cli/testdata/browser-request-v2.json` (browser-sealed, opened by
the CLI) and `cmd/hush-cli/testdata/cli-request-texts.json` (CLI-sealed, opened by the web).

**Server validation**
* `publicKey`: exactly 1250 bytes; byte 0 = 0x02; bytes 1..65 a valid uncompressed P-256 point;
  bytes 66.. a valid ML-KEM-768 encapsulation key (`mlkem.NewEncapsulationKey768`, which runs the
  modulus check).
* `ephemeralPublicKey`: exactly 1154 bytes; byte 0 = 0x02; bytes 1..65 a valid P-256 point.
  The ciphertext can't be validated, which is by design.

**Local storage / export**
Record `v: 2` = `{ "v":2, "id", "privateKey": b64u(pkcs8 P-256), "pqSeed": b64u(64 bytes),
"publicKey": b64u(requestPublicKey), "manageToken", "labelKey", "label", "createdAt",
"expiresAt", ... }`. `labelKey` is required: a record without one (or with `null`) is refused,
since neither its link nor its reply's MAC could be checked.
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
  "labelKey": b64u, "label": string, "createdAt", "expiresAt", "collected"?: bool,
  "cancelled"?: bool }`. This is a client-side trust boundary (same-origin scripts and anyone with
  the browser profile can read it), exactly as in Yopass. It is never put in a URL.
  * **Inbox:** `/inbox/{requestId}` (no fragment) loads the key from localStorage.
  * **Export / import:** the record JSON can be copied out and pasted into another browser
    (import refuses to overwrite a different key for the same id).
  * `/request` lists the requests stored in this browser (status via the manage token).
  * The inbox polls the response endpoint every 15 s while `open`.

## 2. HTTP API

The machine-readable contract is [`docs/openapi.yaml`](openapi.yaml) (OpenAPI 3.1): every
route, parameter, status, error code, header and schema. The contract test
(`internal/server/openapi_test.go`) compares it with the server's routes and validates real
traffic against it, so it cannot drift; this section explains the reasons behind it.

* JSON bodies, `Content-Type: application/json` unless noted.
* **All non-GET requests to `/api/*` must send header `X-Hush-Client: 1`** (CSRF defence;
  the server rejects them with 403 otherwise).
* Errors: `{ "error": "human readable", "code": "machine_code" }` with proper HTTP status.
  Codes: `bad_request` (400; 415 for a wrong `Content-Type`), `unauthorized` (401),
  `recipient_required` (401: a restricted secret needs its recipient to sign in or verify an
  email code, §4.5), `forbidden`, `read_only`, `not_recipient` (signed in as someone else) and
  `invalid_code` (wrong or expired email code) (403), `not_found` (404), `too_slow` (408),
  `not_ready`, `conflict`, `already_uploaded` and `upload_in_progress` (409, the last with
  `Retry-After`; see §2.2), `key_changed` (412), `too_large` (413), `rate_limited` and
  `quota_exceeded` (429), `internal` (500), `unavailable` and `outcome_unknown` (503),
  `storage_full` (507).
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
* Every `/api/*` response (errors and 429s included) carries `X-Hush-Build: <build ID>`
  (§2.12).
* Compatibility: API changes are additive; a renamed or removed field or endpoint keeps
  working for at least one minor release (CONTRIBUTING "API compatibility"). Open tabs of
  the previous release call this API during and after a rolling update.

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
  "limits": { "maxSecretBytes": 1048576 /* decoded envelope, for THIS caller's new secrets and request replies: signed out
                                           -> limits.max_secret_bytes_anonymous (64 KiB) */,
              "maxSecretBytesSignedIn": 1048576 /* limits.max_secret_bytes: signed-in creators and
                                                   API tokens (what signing in allows) */,
              "maxFileBytes": 104857600 /* encrypted stream */,
              "expiries": [3600, 86400, 604800], "defaultExpiry": 86400,
              "maxExpiry": 2592000, "allowCustomExpiry": true },
  "features": { "files": true, "requests": true, "receipts": true, "readOnly": false },
  "user": { "email": "a@b.c", "name": "A" } | null,
  "build": "be22ae1469cf" /* the embedded UI bundle's build ID, = X-Hush-Build (§2.12) */
}
```
`GET /api/me` → `{ "user": {...} | null }`.

The document for signed-out callers is identical for every request (nothing in it depends on
request headers such as `Accept-Language`, so it carries no `Vary`); it is encoded once and
served from memory.

Auth (server-rendered redirects, not JSON):
`GET /auth/login?next=/path`, `GET /auth/callback`, `POST /auth/logout` (a fetch with
`X-Hush-Client` gets 200 JSON with the URL to go to, a form post from this origin 303 → `/`;
§4.9). When `auth.enabled && requireForCreate` and the user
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

`PUT /api/secrets/{id}/file` — headers `X-Upload-Token`, `Content-Type: application/octet-stream`
(what clients send; not checked), `Content-Length` = declared `fileSize`. Body is the encrypted stream. 204 on success. Until this
succeeds the secret's state is `pending` and cannot be opened (`409 not_ready`).
Answers, and what a client does with them (the CLI and web retry with the same token):

| Status / code | Meaning | Client |
|---|---|---|
| 204 | stored | done |
| 409 `already_uploaded` | the file is already stored (a retry after a lost 204) | treat as success |
| 409 `upload_in_progress` + `Retry-After` | another attempt holds the file (one on the same instance is stopped first; one elsewhere is taken over once it has made no progress for `http.transfer_idle_timeout` plus a quarter of it) | wait, retry |
| 408 `too_slow` | below `limits.min_transfer_bytes_per_sec` after 30 s, or stalled for `http.transfer_idle_timeout` | retry on a better connection |
| 400 `bad_request` | `Content-Length` ≠ `fileSize`, or the body was short | fix / retry |
| 503 `unavailable` / 507 `storage_full` | the record or file store failed / is full | retry later |
| 404 `not_found` | wrong token, or the secret is gone (revoked, expired, past `limits.upload_window`) | give up |

Any failed attempt hands the secret back to `pending` (the final pending → ready update is
detached from the request, so a client aborting at 100 % can't leave it stuck), and the upload
token stays valid until the secret is gone. Each attempt records an attempt ID and a progress
time with the `uploading` state: its start, refreshed every quarter of
`http.transfer_idle_timeout` while its bytes keep arriving (one store write then, not one per
chunk). Only that attempt may finish or revert it. If an attempt never ends (its instance
crashed, or its revert failed through a store outage), the token holder's next attempt, on any
instance, takes over once the recorded progress time is older than `http.transfer_idle_timeout`
plus a quarter of it (an attempt without progress that long has been cut off by the server); a
slow upload that keeps progressing is never taken over. The old attempt, should it still run,
can then neither finish nor revert (nor delete the stored file). The file must arrive within `limits.upload_window` (default 1 h) of the create: until
then the record expires at that deadline and its full expiry is kept aside; after it the
sweeper deletes the secret and releases its reserved bytes (a reply's request reopens).

`DELETE /api/secrets/{id}` — header `X-Upload-Token`: the creator of a file secret deletes it
(the web app's "Start over" after an unfinished upload; no read receipt needed). Any file state;
the file is deleted with it, its bytes released, a receipt marked revoked and a reply's request
reopened. 204; 401 `unauthorized` without the header; 404 `not_found` for a wrong token, a text
secret or a secret that is gone.

`GET /api/secrets/{id}` (does NOT burn) →
`{ "id", "oneTime", "hasFile", "fileSize", "passwordProtected", "expiresAt", "ready": bool }` or 404
(`expiresAt` is the secret's expiry, also while its file is still being uploaded).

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
works again; so does a 503 `outcome_unknown` or 429, and a repeat whose predecessor did consume
the claim gets 404. A one-time download is therefore safe to repeat with the same token until
its answer starts (the CLI does, §4.11). After a one-time download the record delete is
retried; if it still fails, the record expires later and the sweeper treats it as burned.

### 2.3 Read receipts

Receipt token is shown to the creator once; server stores only `sha256(token)`.
Header `X-Receipt-Token: <token>`.

`GET /api/receipts` →
```jsonc
{ "secretId": "...", "createdAt": "...", "expiresAt": "...", "oneTime": true, "hasFile": false,
  "status": "pending|viewed|burned|expired|revoked",
  "views": 0, "firstViewedAt": null, "lastViewedAt": null }
```
`DELETE /api/receipts` → revokes (deletes) the secret; 204. 409 `conflict` when the secret was
already viewed (one-time), revoked or has expired (so a repeat is safe); 404 for an unknown
receipt.

Receipts are retained until `expiresAt + receipts.retention` (default 7 days).

### 2.4 Secret requests

`POST /api/requests` (auth like create)
```jsonc
{ "publicKey": "<b64u requestPublicKey (§1.4, 1250 bytes)>", "replyVerifier": "<b64u SHA-256(replyToken), 32 bytes (§1.4)>",
  "label": "<b64u envelope sealed with labelKey (§1.4 Label and note)> | \"\"",
  "expiresIn": 604800, "responseExpiresIn": 86400 }
// replyVerifier: required, exactly 32 bytes (400 otherwise).
// label: at most 4 * requests.max_label_length + 512 bytes after decoding (400 otherwise);
// an envelope sealing an empty label is accepted (links always carry the labelKey).
// 201
{ "id": "...", "expiresAt": "...", "manageToken": "..." }
```
`GET /api/requests/{id}` (for the responder; header `X-Reply-Token: <b64u replyToken>`, §1.4
"Reply authorisation": without a matching token 404 `not_found`, as for an unknown request) →
`{ "id", "label" /* encrypted, as stored */, "publicKey", "keyVersion": 1, "expiresAt",
   "status": "open|fulfilling|fulfilled|cancelled|expired", "requestedBy": "a@b.c" | null }`
`keyVersion` starts at 1 and increments with every key replacement (§4.7).
`requestedBy` is null when the requester was not signed in; the UI then warns the responder
that the requester's identity is unverified.

`POST /api/requests/{id}/response` (anonymous allowed; header `X-Reply-Token` as for the GET:
404 `not_found` without a matching one, checked after the body's shape and before anything else)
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
ciphertext. The reply secret is stored first and then attached to the request; if that attach
fails with an unknown outcome, the request is rewritten unchanged and the outcome decided in
that update: a fencing write, since the attach may only be delayed (its `EXEC` still in flight)
and the rewrite fails its `WATCH`, so a reply found not attached can never be attached later.
Attached → 201 as usual; not attached → the reply is deleted and the answer is 503
`unavailable` (or 409 `conflict` if another reply won meanwhile); the fence failed, its own
outcome is unknown, or the request is gone (an expired Redis record stays until swept, and a
late attach would revive it) → the reply is kept (it expires on its own) and the answer is 503
`outcome_unknown`.

**Fulfilling.** A text reply makes the request `fulfilled` at once. A reply with `hasFile: true`
makes it `fulfilling`: answered, but the file is still being uploaded. It becomes `fulfilled`
(and `request.fulfilled` is emitted, the requester notified) when that upload completes; the
update is retried, and a request read while its reply's file is already stored is settled then.
Before the reply becomes ready, the request records that its file was stored (if that write
fails, the upload fails with 503 `unavailable` and can be retried).
While fulfilling, further responses and key replacements get 409 `conflict`, the requester's
`GET …/response` reports `fulfilling` with `secretId: null` (nothing to collect yet), and the
responder may retry the upload with the same upload token (§2.2). Like every file secret, the
pending reply expires after `limits.upload_window` (default 1h, `> 0`, at most
`limits.max_expiry`) instead of `responseExpiresIn`; when the file is stored it gets its full
lifetime back. If the window passes first, the sweeper deletes the reply secret and its partial
data, releases its quota and reopens the request (`open`, same `keyVersion`, label and note
kept), emitting `request.reopened`; a late upload then gets 404. The request also reopens when
it is read while `fulfilling` and its reply no longer exists without its file ever having been
stored (the sweeper removed it but its report was lost: a lost Redis reply, or a crash between
the sweep and its handling), and when the responder deletes the reply with its upload token
(`DELETE /api/secrets/{id}`, §2.2). A `fulfilling` request whose reply had its file stored and
is gone when read (expired, or opened) is settled as `fulfilled` instead: it was answered.
A responder's reply counts against the responder's text limit: `limits.max_secret_bytes` when
signed in (or with an API token), `limits.max_secret_bytes_anonymous` otherwise (§2.7).

`GET /api/requests/{id}/response` — header `X-Request-Token: <manageToken>` →
`{ "status": "open|fulfilling|fulfilled|cancelled|expired", "secretId": "..." | null,
   "ephemeralPublicKey": "..." | null, "fulfilledAt": "..." | null }`
`DELETE /api/requests/{id}` — header `X-Request-Token` → cancels; 204.

### 2.5 Dashboard (logged-in users only)

`GET /api/me/secrets` → `{ "items": [ receipt objects as in 2.3 plus "id" (receipt id) ], "truncated": false }`
`DELETE /api/me/secrets/{secretId}` → revoke own secret; 204. 404 when the secret is not the
user's or is gone (viewed, revoked, expired).
`GET /api/me/requests` → `{ "items": [ { "id", "label" /* encrypted */, "note" /* encrypted */, "status", "createdAt", "expiresAt", "fulfilledAt" } ], "truncated": false }`
Both lists hold at most 500 items, newest expiry first; `truncated: true` when more exist.
(the UI decrypts labels with the locally stored `labelKey` when this browser has it).
`DELETE /api/me/requests/{id}` → cancel own request; 204 (409 `conflict` when already cancelled).

### 2.6 Ops

`GET /livez` → `ok` (liveness): 200 whenever the process serves HTTP, also while draining;
never touches the store or the file store. Use it for liveness (and startup) probes: a store
outage can't be fixed by a restart, and restarting every instance at once would only slow the
recovery.
`GET /healthz` → `ok` (health incl. the database: 503 JSON `{"code":"unavailable","error":…}`
with `Retry-After: 5` when it is down). For monitoring and the image's `HEALTHCHECK`
(`-health-check`), not for liveness probes.
`GET /readyz` → `{"status":"ok"}`, or 503 `{"status":"draining","code":"unavailable",…}` with `Retry-After` once shutdown has begun
(readiness: load balancers and Kubernetes readiness probes route on this).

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

Records are opaque bytes to the stores (kind, ID, expiry, owner, data). The data is JSON with
short field names, except a secret's: `uvarint(len(meta)) || meta || ciphertext`, the JSON
metadata followed by the raw envelope, so the server decodes the API's base64url once on create
and encodes it once on open, and stores a quarter fewer bytes. The API's wire format is unchanged.

Record stores (`internal/store`, one conformance suite for all):
* **SQLite** (WAL): a rowid table `records(kind, id, expires_at, owner, data)` with the primary
  key (kind, id) as a separate index, data last. (Keyed `WITHOUT ROWID`, a large record sat in
  the key's B-tree and every key comparison of a lookup read it from its overflow pages: misses
  were ~10× slower with 32 KiB secrets stored.) One writer connection plus a read pool; writes
  are queued and group-committed, at most 256 operations or 8 MiB of payload per transaction (a
  larger single operation runs alone). Every operation keeps its own outcome: an operation
  whose context ended while queued never runs (a cancelled create is never stored), a failed
  batch is rolled back and its operations re-run one by one so a bad one fails alone, and a full
  disk answers that operation `ErrStorageFull`. A `PASSIVE` checkpoint runs every 25 ms on its
  own connection, and a syncer flushes the database pages it copied, off the writer's path. The
  WAL only restarts from its beginning when a write transaction starts with every frame copied,
  which a steady stream of writes never allows: from 16384 frames (64 MiB) on, the checkpointer
  catches up (up to 4 passes back to back) and then has the writer run a short `PASSIVE`
  checkpoint between two batches, after which its next transaction restarts the WAL. Before,
  the WAL grew to the `wal_autocheckpoint` backstop (50000 frames), where a commit flushed
  ~200 MB of WAL and a second of dirty pages inline: stalls of 0.2–0.5 s under sustained
  creates. The backstop stays, and `journal_size_limit` (64 MiB) trims the WAL file. Durability:
  `synchronous=FULL`, so every commit fsyncs the WAL before any of its operations is answered
  (one fsync per group commit); checkpoints sync the WAL, then the database.
  `Close` answers still-queued operations with an error.
* **Redis/Valkey**: create (with its index entries) and the one-time consume (read + delete)
  are Lua scripts, one atomic round trip each. A connection lost after a consume was sent is
  `ErrOutcomeUnknown` (never retried). Updates (file claims, request state) keep
  `WATCH`/`MULTI`/`EXEC`, preceded by a plain existence check so a missing record costs one
  round trip.
* **Redis Sentinel** (`database.url` with `master_name`, Yopass's syntax: the host and each
  `addr` parameter are Sentinels, userinfo authenticates against them, `username`/`password`
  parameters or `database.username`/`password` against the primary, `database.sentinel_*`
  override the userinfo): go-redis's failover client (`NewFailoverClient`, the same
  `*redis.Client`, so scripts, transactions and pipelines are unchanged; same timeouts and no
  implicit retries). It asks the Sentinels for the primary and follows `+switch-master`.
  Options that read from replicas are refused (every one-time read writes). A reply that
  refused a command without running it (`READONLY` from a demoted primary, `MASTERDOWN`,
  `LOADING`, `EXECABORT`) is never `ErrOutcomeUnknown`: go-redis drops that connection, and the
  store retries the command (also a consume) up to twice with jittered backoff; scripts not yet
  cached on a new primary fall back from `EVALSHA` to `EVAL`. Replication is asynchronous:
  acknowledged but unreplicated writes (a create, a consume) can be lost in a failover.
* The hourly re-derive of `max_total_bytes` reads the counter and scans the secret records as
  of one instant, without blocking writes: SQLite in one read transaction (WAL snapshot;
  about 1 s for 1 000 000 rows, while writes go on; a write transaction would block them that
  long), the in-memory store from a copy taken under its lock, Redis by `SCAN` with each page
  marked by a script (one scan per prefix at a time, under a one-minute lease renewed after
  every `SCAN` step, also one that found no records of the kind). At most 1 000 000 records per run, pending uploads included (no separate list, so no
  cap on them).
`GET /metrics` (Prometheus; off by default; served on `metrics.addr`,
or on the main listener when `metrics.addr` is empty).
Static branding assets: `/branding/*` from `theme.assets_dir`. URLs the server emits for them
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
| RW dir | `realpath(files.dir)` (disk driver) | `.upload-*` temp, rename, directory fsync, `utimensat`, delete, orphan sweep listing |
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
  foreign (except `/auth/callback`). An `Origin` listed for a separately hosted UI (§2.11) is
  first-party, whatever `Sec-Fetch-Site` says; the email-code grant cookie (§4.5) follows the same
  rule.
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
  only from trusted peers. Like the address headers, only its rightmost value counts (the last
  header line, last comma-separated element: what the closest proxy set or appended; with
  `Forwarded`, `proto=` is read right to left too). A client-sent `https` to its left is
  ignored, so the proxy must set or append the scheme it received. Config checks: a valid header token; not `Host`, `Cookie`,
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
    `/livez`, `/healthz` and `/readyz` count only for clients that are neither loopback nor trusted proxies;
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
  `api_write_timeout` (60 s); file transfers `transfer_idle_timeout` (60 s) without progress
  (progress in either direction extends both deadlines, so an upload's answer and a download's
  connection outlive the timeout while bytes flow).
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
* Secret size: `limits.max_secret_bytes` (1 MiB) for signed-in creators and API tokens;
  `limits.max_secret_bytes_anonymous` (64 KiB, lowered to `max_secret_bytes` if larger) for
  signed-out callers. Replies to a request count for the responder, who sends the bytes: a
  signed-out responder gets the anonymous limit (otherwise answering a request one made
  oneself would lift it). Over it: 413 `too_large` (the request body limit follows the same
  limit; a declared `Content-Length` over the body limit is refused unread and the connection
  closed). `/api/config` reports the limit that applies (§2.1).
* Quotas (`limits.*`, 0 = off): `max_total_bytes` (a store counter of every secret's bytes:
  its decoded envelope plus its declared file size; reserved at create, released on
  burn/revoke/expiry, re-derived hourly by the sweeper from all secret records, expired-but-
  unswept ones included: each counts its envelope and declared file size, exactly what its
  create reserved. The store reads the counter and the records as of one instant T, and the
  counter's error at T (sum − counter) is added to it, so creates and deletes during the scan
  count exactly once wherever the scan is. The counter also counts the corrections applied, and
  a correction lands only if that count is still the one read at T: another instance whose scan
  ran after this one's ended (on Redis, its lease ends with the scan) but before the correction
  landed computed the same correction, and only one of the two is applied. Redis has no snapshots: each record carries the
  number of the scan that counted it or during which it was created, so `SCAN` repeats and
  records created during the scan are skipped, and a record deleted or swept before the scan
  reached it is handed to the scan by its delete (a list emptied with every page and expiring
  with the scan's lease, so a burned secret's ciphertext stays there for one page at most, or
  until the lease of a scan whose instance died runs out). The one residual: a request in flight
  at T, between its reservation and its create or between its delete and its release, is
  counted as drift until the next run) → 507 `storage_full`;
  `bytes_per_ip_per_hour` (1 GiB; the same bytes per client and, separately, per owner/API
  token, fixed one-hour window, keyed by HMAC) and `bytes_per_ipv6_48_per_hour` (4 GiB; the same
  for all clients in one IPv6 /48 together, against rotating through its /64s) → 429
  `quota_exceeded`. A create that fails after reserving (a store error, a failed receipt, a
  reply that lost the race for its request) refunds every counter, an hourly one only into the
  window it charged (identified by the counter's expiry, recorded at the charge): once that
  window has ended the refund is dropped rather than taken off the next one. An unknown store
  outcome keeps the charge. A file secret's declared size stays reserved only until
  `limits.upload_window` (1 h) unless its file arrives (§2.2); `max_live_secrets_per_owner`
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
| ID-free SPA pages (`idFreePages`: `/`, `/index.html`, `/receipt`, `/request`, `/dashboard`, `/receipts`, `/help`) | `http.html_cache_control`, default `no-cache` (+ `CDN-Cache-Control`/`Surrogate-Control: max-age=N` with `http.html_cdn_max_age`). With accounts the prerendered page depends on the session (top bar, embedded `/api/config`): `private, no-cache` (`no-store` kept), `Vary: Cookie`, both CDN headers `no-store` | ETag (signed-out pages) |
| Every other path: `/s/<id>`, `/r/<id>`, `/inbox/<id>`, unknown pages, API, redirects, errors | `private, no-cache` unless already `no-store`; always `CDN-Cache-Control: no-store`, `Surrogate-Control: no-store` | ETag (pages) |
| Other embedded files (`/favicon.svg`, `/config.json`, the app icons, `/sw.js`), `/manifest.webmanifest` (from `theme`), `/offline.html` (§2.13) | `public, no-cache` | ETag |
| `/branding/*?v=<current hash>` | `public, max-age=31536000, immutable` | ETag |
| `/branding/*` otherwise | `public, no-cache` (or `max-age=theme.assets_max_age`) | ETag (content hash) |
| `/api/*`, `/auth/*` (downloads included) | `no-store, no-transform` | — |
| `/livez`, `/healthz`, `/readyz`; `/metrics` on `metrics.addr` | `no-store` (`/metrics` on the main listener falls under "every other path") | — |
| Any other status ≥ 300 except 304 | `no-store` unless the handler set a policy | — |

The SPA shell is the same bytes for every user. A cacheable response never carries
`Set-Cookie`; if one would, it is downgraded to `private, no-store` and a warning is logged once.

**IDs never reach a shared cache (hard rule, not configurable).** A cache entry is keyed by
its URL, so a stored `/s/<id>` would put the ID into the edge's keys, purge tooling and logs.
`idFreePath` is an allowlist: the ID-free pages above, the embedded `/assets/` files and other
embedded files, by exact path; `/branding/*` only when a file is actually served (200/304).
Every other path, including unclean ones the mux redirects, counts as carrying an ID.
`securityHeaders` sets `CDN-Cache-Control: no-store` and `Surrogate-Control: no-store` on those
before any handler runs, and `cacheGuard` enforces on every status (304s, redirects such as the
`frontend_url` 302, errors, 429s): `Cache-Control` becomes `private, no-cache` unless it already
contains `no-store`, and both CDN headers are `no-store`. `http.html_cache_control` (validated
at startup: known directives only, integer arguments, no contradictions, no `immutable`) and
`http.html_cdn_max_age` apply to the ID-free pages only. A shell that browsers or edges may
reuse without asking (`max-age`, `stale-while-revalidate`, `s-maxage`, `html_cdn_max_age`)
without `http.assets_url` logs a startup warning (§2.12).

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

CSP: the SPA shell gets `default-src 'self'; script-src 'self'; style-src 'self'` (+ the hash of
a prerendered page's boot script in `script-src` and of any inline `<style>`, such as its inlined
bundle stylesheet, in `style-src` (internal/server/prerender.go); never `'unsafe-inline'`; + `http.assets_url`'s origin in `script-src`,
`style-src` and `connect-src` only, §2.12), `img-src 'self' data: blob:` (+ external logo/favicon
hosts), `connect-src 'self'`, `font-src 'self'`, `object-src 'none'; base-uri 'none'; frame-ancestors 'none'`,
`form-action 'self'` (+ the OIDC issuer's origin), `require-trusted-types-for 'script';
trusted-types hush-sw` (the one policy: it turns exactly `/sw.js` into a script URL to register
the service worker, §2.13), and `upgrade-insecure-requests` on https. Every non-HTML response (API,
`/auth` JSON and redirects, downloads, health, assets, errors) gets
`default-src 'none'; frame-ancestors 'none'; sandbox`; `/sw.js` gets
`default-src 'none'; connect-src 'self'` (a worker's fetches follow its own script's policy); `/branding/*` gets
`default-src 'none'; style-src 'unsafe-inline'; img-src 'self' data:; frame-ancestors 'none'; sandbox`
plus `Content-Disposition: inline`, so an operator SVG opened directly can't run script.
`http.csp_report_uri` adds `report-uri`/`report-to` and `Reporting-Endpoints`, but only to
responses whose URL carries no ID: a violation report's `document-uri` is the page URL, and on
`/s/<id>`, `/r/<id>`, `/inbox/<id>` or `/api/(me/)?(secrets|requests)/<id>` that ID is a bearer
capability that must not reach a (often third-party) report collector. Those paths, and any
unknown path, get the same policy without the reporting directives; Trusted Types violations
caused by browser extensions are routine, so reports would otherwise leak IDs regularly.
Pages also get `Integrity-Policy: blocked-destinations=(script)` (§2.12).
`/auth/logout` sends `Clear-Site-Data: "cache", "cookies"` (never `"storage"`: localStorage
holds request keys and receipts). The metrics listener sends `nosniff`, `no-store` and
`default-src 'none'; frame-ancestors 'none'`.

With a separately hosted UI (§2.11), `/branding/*` gets `Cross-Origin-Resource-Policy:
same-site` (`cross-origin` when a listed UI is cross-site): the UI loads the logo and custom CSS
as no-cors subresources. Everything else keeps `same-origin`; CORP does not apply to CORS-mode
requests, so it never blocks the UI's API calls. COOP and COEP only govern documents, and no
document is served on the API's origin then.

### 2.10 File storage (`internal/blob`)

**Layout.** A secret's encrypted file is stored under a keyed name, never under its ID (an ID
is enough to burn a one-time secret, so whoever can merely list the files, e.g. a backup tool,
S3 access logs or a broad `ListBucket` policy, must not learn IDs):
`name = "f." + lowercase hex(HMAC-SHA256(key, "hush-blob-v1\x00" + id))` (66 characters).
Disk: `<files.dir>/<name>`, written to a `.upload-*` temp file (fsynced) and renamed into
place, and the directory is fsynced after the rename, before the upload is answered: a power
loss cannot lose the file of a ready secret (as `synchronous=FULL` keeps its record). S3:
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
carries its record's expiry (for a secret waiting for its file: its full expiry, which
`finishUpload` restores). Disk: the file's modification time, set before the rename, so
the name never appears without it. S3: user metadata `X-Amz-Meta-Hush-Expires` (RFC 3339 UTC).
A secret's expiry never grows after its upload (quarantine only shortens it, and the sweeper
then deletes the file), so the stored value is an upper bound of the record's lifetime.

**Deletes.** Record-driven deletes (one-time download, revoke, cancel, the expiry sweep, a failed
upload, the reopen of an unfinished reply) know the ID and delete exactly (both the keyed and
the legacy name).

**Orphan sweep** (`files.sweep`, default on: every `files.sweep_interval`, default 1h, range
1m-24h, and once at startup; bounded by `maxBlobScan`): a keyed file is
deleted when its stored expiry plus the grace period (1 h) has passed, or, when the expiry is
missing or unparsable (S3), when the object is older than `limits.max_expiry` plus grace. The
stored expiry wins over the current `max_expiry`, so lowering it never deletes live files. S3
needs one HEAD per listed object. Abandoned `.upload-*` temp files older than the grace period
are removed. (The total-bytes re-derivation counts records, not files, and runs hourly whatever
`files.sweep` says: §2.7.) `files.sweep: false` stops only this sweep (and the migration below):
record expiry, the record-driven deletes above, quota release, upload windows and request
settling keep running. It is meant for S3 buckets with a lifecycle rule (age `limits.max_expiry`
+ 1h, rounded up to whole days: a file is stored after its secret was created, so it is never
older than `max_expiry` while the secret lives); the startup log names that age. With the disk
driver it logs a warning: nothing else removes leftovers there.

**Migration** of files stored before keyed naming (legacy names = IDs): `Get` falls back to the
legacy name when the keyed one is missing (and checks the keyed name once more, in case a
migration moved it meanwhile); `Delete` removes both. The orphan sweep (so: at startup and
hourly) migrates each legacy file: if its secret record exists, it is moved to its keyed name
with the record's expiry (disk: `Chtimes` then `os.Rename`; S3: `CopyObject` with the metadata,
then the old object is deleted; afterwards the record is checked again and, if it was deleted
meanwhile, the keyed copy is removed too: an S3 `Delete` running during `CopyObject` found no
keyed object to delete yet); otherwise, once older than the grace period, it is deleted as
an orphan. A run migrates at most 10 000 files, is idempotent and safe with several instances at
once (a file deleted or moved meanwhile is skipped), and logs one summary line with counts only
(`blob maintenance migrated=… legacyOrphansDeleted=… expiredDeleted=… failed=…`), never IDs or
names. Once no legacy files remain, the fallback only costs extra lookups on a miss.

Logs about files use `events.Fingerprint(id)` as everywhere else; errors from the drivers have
stored names replaced by `<file>`.

### 2.11 Cross-origin UI (`frontend_url`, `http.cors.allowed_origins`)

The web UI can be hosted on another origin (a static host or CDN) with Hush as its API (Yopass
`--frontend-url`). `public_url` stays the API's origin (OIDC callback, cookies) and is required.

* **Listed origins:** `frontend_url`'s origin plus `http.cors.allowed_origins`, each an exact,
  normalised origin (lower case, no default port, no path). `*`, `null` and `http://` origins
  other than loopback are refused at startup: credentials are involved, and a UI served over
  plain HTTP could be rewritten in transit.
* **CORS** on `/api/*` and `/auth/*` only, before rate limiting (so a 429 is readable): a
  preflight (`OPTIONS` with `Access-Control-Request-Method`) from a listed origin gets 204 with
  `Access-Control-Allow-Origin: <origin>`, `-Allow-Credentials: true`, `-Allow-Methods: GET, HEAD,
  POST, PUT, DELETE`, `-Allow-Headers: Content-Type, X-Hush-Client, X-Upload-Token,
  X-Download-Token, X-Receipt-Token, X-Request-Token, X-Reply-Token, X-Request-ID` (never `Authorization`: API
  tokens are not for browsers) and `-Max-Age: 600`; from any other origin 403 without CORS
  headers. Actual responses to a listed origin (errors and 429 included) carry `-Allow-Origin`,
  `-Allow-Credentials` and `-Expose-Headers: Retry-After, X-Request-ID, X-Hush-Revocation,
  X-Hush-Build`.
  Every `/api` and `/auth` response carries `Vary: Origin`. Without listed origins there are no
  CORS headers and preflights are not answered, as before.
* **CSRF is unchanged:** non-GET `/api` calls still need `X-Hush-Client` (and an `Origin` other
  than `null`). Only listed origins pass the preflight that a cross-origin request with that
  header needs, and only they are first-party for the cookie check (§2.7); every other origin's
  requests stay anonymous. A browser cannot forge `Origin`. A preflight cached for a since
  removed origin (at most 10 minutes) gains it nothing: its requests are anonymous at once.
* **Cookies:** if every listed origin is on the same site as `public_url` (schemeful same-site:
  same scheme and registrable domain by the public suffix list, `golang.org/x/net/publicsuffix`;
  an IP address or single-label host is its own site), the session cookie stays `SameSite=Lax`,
  which browsers send on same-site requests. If one is cross-site, the session cookie becomes
  `SameSite=None; Secure` (`public_url` must then be https, or startup fails) and a warning is
  logged: SameSite no longer helps against cross-site requests (the `X-Hush-Client` and `Origin`
  checks still do), and browsers that block or partition third-party cookies (Safari, Firefox)
  won't keep a cross-site UI signed in. The login-flow cookie stays `Lax` (it rides the IdP's
  top-level redirect). The session cookie is **not** `Partitioned` (CHIPS): it is set during
  the callback, a top-level navigation on the API's own site, so a partitioned cookie would be
  keyed to the API's site and never sent from the UI. The email-code grant cookie is set and
  sent by the UI's own fetches, so for a cross-site UI it is `SameSite=None; Secure;
  Partitioned` (keyed to the UI's site; same-site: `Strict` as before).
* **Redirects:** after the OIDC callback the browser goes to `frontend_url` + the `SafeNext`
  path; sign-out (and the sign-in failure page's link) leads to `<frontend_url>/`, and
  `auth.logout_redirect` sends `post_logout_redirect_uri=<frontend_url>/`.
* **Links:** `linksUrl` = `links_url` || `frontend_url` || `public_url`; notification mails link
  to `frontend_url` || `links_url` || `public_url` (creators sign in on the UI). Webhook
  payloads carry no links.
* **Embedded UI:** with `frontend_url`, every SPA page answers `302` to the same path and query
  on `frontend_url` (`no-store`). Browsers carry a URL fragment over to a `Location` without
  one, so existing `/s/<id>#key` links keep working. The target's host is always
  `frontend_url`'s, so this is no open redirect. Not serving the UI also means no HTML ever runs
  on the origin that holds the session cookie. `/assets/*` stays served (harmless static
  files).
* **`/api/config`** adds `apiUrl` (= `public_url`) and `theme.faviconUrl`; with listed origins,
  `auth.loginUrl`, `auth.logoutUrl`, `logoUrl`, `theme.customCss` and `theme.faviconUrl` are
  absolute URLs on the API. `downloadUrl` (open response) stays a path on the API.

Limitation: errors that net/http writes before any handler runs (400 for a malformed request,
431 for oversized headers) carry none of these headers; they have no body worth protecting.

### 2.12 Rolling updates and the asset origin (`http.assets_url`)

The UI bundle is content-hashed files under `/assets/`, embedded per release. Mid-rollout a
page from one release can reach an instance of another that lacks its files (blank page), and
open tabs keep running old code against the new API.

* **Asset origin:** `http.assets_url` (https, http only for loopback; an optional path; no
  user info, query, fragment, `.`/`..` segments or characters that could leave an HTML attribute
  or a CSP source list; refused with `frontend_url`) is a base URL that keeps every release's
  files. At startup `rewriteAssetTags` points every `<script src>` and stylesheet, modulepreload
  or preload `<link href>` to an embedded `/assets/` file at `<assets_url>/assets/<file>` and
  adds `crossorigin="anonymous"` if missing (Vite already writes `crossorigin`). Icons stay on
  this origin (they would need `img-src`). The origin, not the path, is added to `script-src`,
  `style-src` and `connect-src` (the word list, below): CSP ignores paths after redirects, and
  SRI is what vouches for the bytes. COEP `require-corp` is satisfied because the loads are
  CORS-mode; the asset origin must answer with `Access-Control-Allow-Origin` for Hush's origin.
  Hush keeps serving `/assets/`. There is no runtime fallback to it (that needs an inline
  `onerror` script, which the CSP forbids).
* **Subresource Integrity, always:** `integrity="sha384-<base64>"` of the exact embedded bytes
  on every such tag, with or without `assets_url`. SRI hashes the decoded body, so Hush's and
  nginx's gzip variants verify. A tag referencing a file missing from the build fails startup.
  The asset origin is therefore trusted for availability only. Lazily imported chunks would not
  be covered by the tags, so there are none: Vite's own code splitting stays off
  (`build.modulePreload.polyfill: false`, a single entry). The passphrase word list
  (`assets/wordlist-<hash>.txt`, §4.13) is data, not code: a build plugin (`wordlistAsset` in
  `web/vite.config.ts`) emits it as a hashed asset and puts its file name and SHA-384 into the
  main bundle, and the app loads it with `fetch(url, { integrity: "sha384-…", credentials:
  "omit" })`, which every supported browser verifies (a mismatch rejects the fetch). The URL is
  resolved against `import.meta.url`, so with `assets_url` it comes from the asset origin like the
  bundle: a CORS request (`connect-src` names the origin, which must answer with
  `Access-Control-Allow-Origin`); on a separately hosted UI it is same-origin. It is listed in
  `-export-assets` and its manifest (with a `.gz` sibling; served as `text/plain; charset=utf-8`).
  Not a script: a lazily `import()`ed module carries no integrity (so `Integrity-Policy` refuses
  it), and verifying it through `<link rel="modulepreload" integrity>` first fails in browsers
  without modulepreload (Safari before 17, Firefox before 115; the load never settled). Not an
  import map with `integrity` either: its inline script would need a CSP hash per build, which a
  separately hosted UI (§2.11, `script-src 'self'`) would have to track. A future lazy chunk would
  fail closed under `Integrity-Policy` in supporting browsers (and in the Chromium e2e suite)
  instead of running unverified.
* **`Integrity-Policy: blocked-destinations=(script)`** on pages (Chromium 138+, Firefox 145+;
  others ignore it): scripts without integrity metadata, and no-cors script loads, are refused.
  Only `script`: the operator's custom CSS (`/branding/`) changes at runtime and carries no hash.
  `require-sri-for` is not sent: it never shipped widely and was dropped from the spec.
  Inline scripts are unaffected (there are none; Trusted Types and the CSP forbid them anyway).
* **Build ID:** the first 12 hex characters of SHA-256 over the sorted `path\0sri\n` lines of
  the embedded assets. Every `/api/*` response carries it as `X-Hush-Build` (set before rate
  limiting, so 429s have it too; exposed via CORS), `/api/config` as `build`, and `index.html`
  as `<meta name="hush-build" content="…">`. It changes exactly when the UI bundle changes,
  including between dev builds, which all report version `dev`. The release version (`-version`)
  is **not** exposed: it would let scanners fingerprint vulnerable releases by one request, and
  it can't tell two dev builds apart. The build ID reveals nothing the hashed asset names in
  `index.html` don't already show. It isn't ordered, so clients compare it for equality only.
  The Vite build writes the same `<meta name="hush-build">` into `web/dist/index.html`
  (`web/src/lib/buildId.ts`, the same algorithm; `testdata/buildid` pins one result for both),
  so a separately hosted UI (§2.11) has its baseline too; the server keeps that tag when it
  agrees and replaces it, with a warning, when it doesn't. The web client
  (`web/src/lib/buildWatch.ts`) believes a different ID once it has seen it 3 times over at
  least 60 s with no sighting of its own ID in between (any resets the count; rollbacks
  included). It then loads the next in-app link to an ID-free page (`idFreePages`) with a full
  page load, or shows a dismissible "Update available — Reload" overlay (no layout shift,
  `role="status"`, no focus change). Never while a revealed secret or reply, a one-time secret
  held in the tab's memory (§3.1), a write, upload, encryption or key generation, or unsaved
  input is on the page (the overlay is hidden then too); and at most once per build
  (`sessionStorage["hush:reloaded-for"]`), after which it only offers the reload.
* **`hush -export-assets <dir>`** runs before config, storage and the sandbox (it works in the
  `FROM scratch` image with a mounted directory). It writes `assets/*` (exact bytes, `0644`,
  atomically via a temporary file and rename), a `.gz` sibling where gzip helps (for nginx
  `gzip_static`), and `manifest.json` (`version`, `build`, file → SRI; replaced each run). An
  existing file of the same name must have the same bytes (a `.gz`: the same decompressed bytes,
  since another Go version may compress differently), otherwise the export fails non-zero:
  hashed names are immutable.
* **Deploy order:** export, sync (add only, never delete), roll out. Retention: keep files as
  long as tabs from that release may be open (months, or forever).
* **Shell caching:** `http.html_cache_control` and `html_cdn_max_age` that let a browser or edge
  reuse the shell are only safe with `assets_url`; Hush warns otherwise (§2.8).

### 2.13 Installable app and service worker

`/manifest.webmanifest` (internal/server/pwa.go) names the app from `theme`: `app_name`,
`primary_color` as `theme_color`, the page background of `theme.mode` as `background_color`, and
the icons (web/public, drawn from the favicon by web/scripts/icons.mjs; with `theme.favicon_url`
that URL is the only icon, `sizes: any`, so the installed app carries the operator's brand).
`<link rel="apple-touch-icon">` follows `favicon_url` too.

The service worker (web/src/sw, built into `dist/sw.js` with the build ID and file list) stores
only what every visitor gets alike:

- install: this build's `/assets/` files, `/favicon.svg` and `/offline.html` into `hush-<build ID>`;
  activate: navigation preload on, every other `hush-*` cache deleted, open pages claimed;
- a same-origin GET navigation is answered with the preloaded response (so a page, the OIDC
  callback included, is requested exactly once), else the network's; only when that fails for want
  of a connection does the cached `/offline.html` answer. Server errors pass through unchanged;
- a GET for one of this build's files: from the cache, else the network;
- everything else (API, `/auth` posts, uploads, other origins, other methods) gets no
  `respondWith`: the browser handles it as without a worker, and nothing of it is stored.

So no page, API answer, secret, request, key or visitor data ever reaches Cache Storage, and an ID
in a URL is never a cache key there. Logout's `Clear-Site-Data` doesn't need `"storage"` for it.

`/offline.html` is built at startup from the prerender's offline view (prerender.go
`offlinePage`) for a signed-out visitor, without the bundle (no external script, no
modulepreload, no embedded config): the top bar without the account area, the notice and a
button that the boot script (`data-offline`) wires to `location.reload()`, which keeps the URL's
fragment, unlike a link. With an operator favicon its icon is `data:,` (the worker doesn't have
the operator's). Served like an ID-free page with the pages' CSP; 404 when the UI build has no
offline view.

The registration (web/src/lib/sw.ts) runs after the load event, only on pages Hush served (they
carry the embedded config, so their CSP is Hush's): the `hush-sw` policy accepts `"/sw.js"` and
throws on anything else, `updateViaCache: "none"`. A separately hosted UI (§2.11) never registers,
so its host's CSP (`trusted-types 'none'` in the examples) logs no violation. With
`http.assets_url` pages load their files from the asset origin, past the worker's copies; the
offline page still works. Each UI build is a new `sw.js`, which browsers install on their next
page load (`skipWaiting`): an open page of the old build then fetches its remaining files from
the network, as it would without a worker. Hush appends to the `sw.js` it serves a hash of
`/offline.html` and `/favicon.svg` (pwa.go `stampServiceWorker`), so a config change that alters
the offline page (name, colors, nav) or a new favicon is a new worker too, which caches the new
copies.

The e2e suite blocks service workers (`serviceWorkers: "block"`: page routes don't see requests a
worker answers) except in `e2e/pwa.spec.ts`.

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

### 3.1 What the browser keeps, and where

Nothing secret is ever sent to the server in plaintext; this is what the web client keeps in the
browser itself. localStorage is a client-side trust boundary (same-origin scripts and anyone
with the browser profile can read it), as in Yopass.

| Where | Key | What | Removed |
|---|---|---|---|
| localStorage | `hush:req:{id}` | Request private keys, manage token, label (§1.4) | Forget, Purge all, Clear collected, "Forget key" on the dashboard |
| localStorage | `hush:request-terminal:v2` | `{ id: status }` of stored requests known to be final (`cancelled`, `expired`, `gone`) | With the request; an entry goes as soon as a non-final status is seen. The unversioned `hush:request-terminal` is dropped on load |
| localStorage | `hush:receipt:{id}` | Receipt tokens of secrets created here (§4.8) | Forget, Clear finished |
| localStorage | `hush:lang`, `hush:theme` | UI language and theme | Never |
| localStorage | `hush:generator` | Password generator options (`{v:1, kind, length, classes, words, separator, …}`, §4.13); never a generated value | Never (replaced on change) |
| sessionStorage | `hush:frag:{path}` | The URL fragment of `/s/:id` (decryption key), `/receipt` (receipt token) and `/r/:id` (fingerprint and label key), so a reload works after the fragment is stripped from the address bar | See below |
| sessionStorage | `hush:reloaded-for` | The build the tab last reloaded itself for (§2.12) | Never (per tab) |
| sessionStorage | `hush:logout-revocation-failed` | Sign-out couldn't end the session everywhere: show a notice | When shown |
| Memory only | held secrets | Ciphertext (never plaintext) and link key of a secret fetched after the user left its page, or fetched but not yet revealed | When revealed, or the tab goes |

**`hush:frag:{path}`.** sessionStorage lives as long as the tab and comes back with it when the
browser restores the tab or the session, so the copy is dropped as soon as it has no more use:

* `/s/:id`: once a one-time secret is handed out (from then on it exists only in the tab's
  memory, which keeps the key with it), or the server answers with its own `not_found` (a
  proxy's bare 404 keeps it). A multi-view secret keeps it until it is gone, so a reload still
  opens it.
* `/receipt`: once the receipt is final (`burned`, `expired`, `revoked`) or `not_found`.
* `/r/:id`: once the reply is sent, or the request is `fulfilled`, `cancelled`, `expired` or
  `not_found`. `fulfilling` keeps it: an unfinished file reply can be withdrawn and the request
  reopens.
* Sign-out drops every copy, except the one of a page that signs out only to come straight back
  with another account (a secret restricted to someone else, §4.5).

**Held secrets.** A one-time secret is burned once fetched, so what the tab fetched must not be
lost to navigation: a page left while an open was in flight (or before a fetched secret was
revealed) keeps the ciphertext in memory, and coming back offers it again; a page mounted again
while that open is still in flight waits for its answer instead of asking for the status (which
would already say `not_found`). An open never starts after its page is gone (e.g. an emailed code
verified late). While anything is held, the tab neither reloads itself for an update nor offers
"Reload" (§2.12).

**Request statuses.** `/request` and the nav badge read each stored request's status
(`GET /api/requests/{id}/response`). Only answers carrying the server's own error code count: a
404/403/401 without one (an ingress default backend during a rollout, a proxy) is "unknown",
looked up again with backoff (1 min doubling up to 30 min), and such a request offers Revoke, not
Forget. A key is deleted only for a final status or after the user confirms (Purge all revokes
first and keeps the key when that fails; the dashboard asks before forgetting an unread reply).

**Reply sends.** `POST /api/requests/{id}/response` is never retried automatically. A timeout, a
connection lost, a gateway's 502/503/504 without our code or `outcome_unknown` leave open whether
the reply was stored: the page says so (`respond.outcomeUnknown`) and offers to send the same
ciphertext again. The page remembers that an earlier send may have arrived even after the text is
edited or the other tab (text/file) is picked, until a send gets a clear answer; a 409 after such
a send says the earlier reply most likely arrived.

## 4. Yopass parity features (contract for the parity round)

Mirrors Yopass behaviour unless noted. Every new config key is optional and off by default
unless stated. Unknown keys are rejected (strict YAML).

### 4.1 Config additions

```yaml
links_url: https://read.example.com   # base for generated share links (split deployments; Yopass --public-url).
                                      # Default: frontend_url, else public_url, else the browser origin.
frontend_url: https://ui.example.com  # separately hosted UI (Yopass --frontend-url; §2.11)
http: { cors: { allowed_origins: [] } }   # more first-party UI origins (exact; never "*")
files: { sweep: true, sweep_interval: 1h }  # file sweep (Yopass --disable-file-cleanup / --cleanup-interval; §2.10)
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
  password_generator: true  # "Generate password" for the secret text and the link password (§4.13)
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

log_format: text            # text | json (env HUSH_LOG_FORMAT); operational log on stderr, UTC
webhooks:
  - name: ops               # optional label for logs (1-64 of A-Z a-z 0-9 . _ -); default webhook-<index>
    url: https://…          # no user:password@ (refused)
```

`hush -health-check [-config f]` loads the config, pings the store, checks the file store (disk
writable / S3 bucket reachable) and exits 0/1 (Docker HEALTHCHECK on distroless).

### 4.2 `GET /api/config` additions

```jsonc
{ "linksUrl": "https://read.example.com" | null,   // links_url || frontend_url || public_url
  "apiUrl": "https://api.example.com" | null,       // public_url (§2.11)
  "policy": { "minExpiry": 60, "forceExpiry": 86400 | null, "defaultOneTime": true, "forceOneTime": false,
              "forceGeneratedKey": false, "defaultReadReceipt": true, "disableOneClickLink": false,
              "prefetchSecret": true },
  "timeouts": { "apiMs": 30000, "transferIdleMs": 60000 },   // §2.7
  "ui": { "helpPage": true, "themeSwitcher": true, "languageSwitcher": true, "hideAppName": false,
          "passwordGenerator": true, "privacyNoticeUrl": null, "imprintUrl": null },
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
  Counts as signed in for `POST /api/secrets`, `POST /api/requests` and the text limit of a
  request reply; with require_for_all it passes the receipt endpoints (`GET`/`DELETE
  /api/receipts`) and status/open/download (`GET /api/secrets/{id}`, `POST …/open`,
  `GET …/file`) of secrets *without* requireAuth or recipient (401 for those). Uploads are
  authorised by their upload token, not the API token. The dashboard (`/api/me/*`) and
  `GET /api/me` ignore it. Allow-lists don't apply. A bad bearer token → 401 even where anonymous access is allowed.
  The CSRF header is still required.
* `require_for_all`: 401 `unauthorized` for anonymous callers on every `/api/*` route except
  `GET /api/config`, `GET /api/me`, `GET /api/requests/{id}` and `POST /api/requests/{id}/response`
  (both authorised by the reply token, §1.4; without it 404 as everywhere),
  file uploads (`PUT /api/secrets/{id}/file`, authorised by the upload token), deletes with an
  upload token (`DELETE /api/secrets/{id}` with `X-Upload-Token`: an anonymous responder's
  "Start over"; without the header it stays 401) and the email-code endpoints (`POST /api/secrets/{id}/code` and `…/code/verify`); a valid email-code grant also
  passes status/open/download of its secret (§4.5).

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

`GET /api/secrets/{id}` adds `"requireAuth": bool, "restricted": bool` (never the address); an
API token gets 401 for restricted and requireAuth secrets.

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
  - Wrong code → 403 `invalid_code` (so is a malformed address or code: only a body that is not
    valid JSON is 400). Only guesses with the right email count. After 5 wrong guesses
    the code is burned. Every code-related failure is indistinguishable apart from the count.
  - Every guess at a restricted secret does the same work (the MAC is compared and the record
    written back, unchanged when the guess doesn't count), so neither the answer nor the timing
    shows whether the address was the recipient's; guesses with any other address can never
    succeed and never use up the recipient's attempts.
* The grant satisfies the recipient check for that one secret (accessMethod `email_code`).
* Audit events: `secret.code_requested`, `secret.code_verified`, `secret.code_failed`, and
  `secret.code_locked` (once, when the secret's lifetime budget of codes is used up; the
  receipt then reports `codesExhausted`).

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

* `POST /api/requests` gains `"note": "<b64u envelope sealed with labelKey>"` (bound to its field,
  §1.4 "Label and note"). The server caps the
  encrypted size at `4 * max_note_length + 512` bytes. 400 if notes are disabled and one is sent.
  `GET /api/requests/{id}` returns `note` (opaque) alongside `label`.
* `PUT /api/requests/{id}/key {"publicKey"}` with `X-Request-Token`:
  - replaces the public key while `open` and increments `keyVersion` (atomically) → 204;
  - not open → 409 `conflict`.
  The old fingerprint links stop verifying (by design). A responder who fetched the old key and
  replies with the old `keyVersion` gets 412 `key_changed`; the request stays open (§2.4).
  The `labelKey`, and so the reply token and verifier, are unchanged (§1.4 "Reply authorisation").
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
  - The nav "Requests" link shows a badge counting local requests with a reply waiting ("9+"
    above nine; the exact count is in the link's accessible name). It is drawn over the link's
    top-right corner, out of the flow: no space is held for it, and it moves nothing when it
    appears. Below 768 px the nav has a row of its own that scrolls sideways instead of
    wrapping (the current page's link is kept in view; an edge with more links fades), and sign
    in / out sits beside the brand.

### 4.8 Receipts in this browser

The creator's browser keeps `localStorage["hush:receipt:{id}"] = {"v":2,"id","token",
"createdAt","expiresAt","oneTime","hasFile"}` (same trust boundary as request keys). `id` is a random
handle, not the secret's ID: the receipts page needs only the token, so the browser keeps nothing that
fetches (and so burns) a secret. Entries stored by earlier versions (`v1`, keyed by the secret's ID) are
stored again that way on the first read. Page `/receipts` lists them with live status, plus Open tracking
page, Forget, and "Clear finished" (burned/expired/revoked/gone).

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
    `--expiration` (1h, 1d, 1w, 90d, combos; default `limits.defaultExpiry`), `--one-time`
    (default true), `--password-stdin` or env `HUSH_PASSWORD`, `--separate-key` (prints the link
    and key on separate lines), `--recipient`, `--receipt` (default server policy), `--note`
    (file note; warns, as it shows in `ps`) or `--note-file PATH|-`.
  - Checks `/api/config` limits before uploading. The links URL (`--url` or `linksUrl`) must
    have no query or fragment (it would end up in front of `/s/{id}`).
  - With `--recipient`: refuses if the server didn't answer `restricted:true`, and revokes the
    secret via its receipt token.
* `hush-cli open <link> [--key K] [--password-stdin] [-o out]` decrypts to stdout, or for files to
  `-o` or the original name (refusing to overwrite unless `--force`). It never decrypts into a path
  with directory components taken from the server/metadata. The temporary file is created in the
  destination directory before the secret is opened, so an unwritable destination fails without
  burning anything; errors after the burn say whether the secret was destroyed. With prefetch
  off and no `-o`, an unwritable working directory does not block text (stdout); a file is then
  saved in a new private (0700) directory under the OS temp directory. `-o -` never writes a
  file's raw bytes to a terminal: refused before opening when the status says `hasFile`, else
  saved under the file's name. `open LINK#KEY` on the command line warns (prefer `open -` or
  `HUSH_LINK`).
* Passwords: the opened envelope stays in memory (as in the web app), so a wrong password is
  asked for again on a terminal, up to 5 tries in all, also after a wrong `HUSH_PASSWORD`. With
  prefetch on, a terminal is asked before opening when the status says `passwordProtected`;
  a password the status did not report is read (or asked for) after opening. After a wrong
  `--password-stdin` password, or without a terminal, the CLI exits at once and says the
  one-time secret is destroyed.
* Decrypted JSON (payloads, file metadata, request label/note tags) and request key files are
  read by the shared strict rules of §1.2 "Reading decrypted JSON" (the same as the web's),
  then matched by exact member names (never Go's case-insensitive struct matching).
* Requests: `request create` sends the reply verifier; `respond` sends the reply token and puts
  the reply MAC into the payload; `request fetch` refuses a reply without a valid MAC (exit 3,
  nothing printed or saved) (§1.4 "Reply authorisation"). A key file without a `labelKey` is
  refused.
* Uploads (`send --file`, `respond --file`) are retried with the same upload token after network
  errors, 429/502/503/504, `outcome_unknown` and `upload_in_progress` (honouring `Retry-After`);
  `already_uploaded` on a retry counts as success. After a final failure (or Ctrl-C) the CLI
  deletes the pending secret with `DELETE /api/secrets/{id}` and its upload token (a reply's
  request reopens); `send` falls back to the receipt token. A file download is retried with the same download token after
  network errors before any answer and 429/502/503/504 (`outcome_unknown` included; honouring
  `Retry-After`; up to 4 attempts within `--timeout`), never once its answer has started. If a
  one-time file still cannot be fetched, the CLI says that opening claimed it and that only that
  run held its download token. A request in state `fulfilling` is reported as "the reply is
  still being uploaded" (`request status`, `--wait` keeps waiting; `request fetch` exits 5).
* `send --generate` (§4.13): the secret is a new password made by `internal/passgen` (the web
  generator's semantics, defaults and limits). Flags: `--length`, `--upper`, `--lower`, `--digits`,
  `--symbols`, `--avoid-lookalikes`; `--passphrase` with `--words`, `--separator` (`-`, `.`, `_`,
  `space`, `none`), `--capitalize`, `--add-digit`. Generator flags without `--generate`, character
  flags with `--passphrase`, passphrase flags without it, impossible options, `--file` and
  `--password-stdin` are usage errors (exit 1) before any request. stdin is ignored: never read,
  polled or checked. It is often shared (`while read -r u; do hush-cli send --generate; done <
  users`), and every probe for "input waiting" either consumes from it, can block, or guesses (a
  pipe's writer may not have started; a regular file's offset says nothing about whose input the
  rest is). `--generate` is explicit, and the value it sent is printed, so piped text that was
  meant as the secret is not lost silently. The link goes to stdout; after it,
  and only once the secret is stored, stderr gets `Generated password|passphrase (about N bits;
  shown only now, keep it private): VALUE`. It is printed to stderr even when stderr is not a
  terminal: that is the only copy outside the secret, and stdout stays link-only for scripts.
* Exit codes: 0 ok, 1 usage/local, 2 server/network, 3 decryption or access refused, 4 request
  closed, 5 no reply yet (or still uploading), 130 interrupted (Ctrl-C; 128+n for SIGTERM and
  SIGHUP, which stop the CLI the same way: partial downloads are removed and the message says
  whether a one-time secret is gone).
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

### 4.13 Password generator

"Generate password" next to the secret text and "Generate" under the link password (create page),
and `hush-cli send --generate` (§4.11). `ui.password_generator` (default `true`, `/api/config`
`ui.passwordGenerator`) shows or hides both web controls; the CLI is unaffected. One definition,
implemented twice: `internal/passgen` (Go) and `web/src/lib/passgen.ts`, held together by
`testdata/passgen-vectors.json` (alphabets, entropy, refusals, and the exact output for fixed
random sequences), which both test suites read.

**Randomness.** Only `crypto/rand` (Go) and `crypto.getRandomValues` (web). Each draw takes one
uint32 (Go: 4 bytes big-endian). A uniform value in `[0, n)` uses rejection sampling: with
`limit = 2^32 − (2^32 mod n)`, values `≥ limit` are discarded and drawn again, else `v mod n`. No
modulo bias, and the same sequence of uint32s gives the same password in both implementations.

**Characters.** Classes, in alphabet order:

| Class | Characters |
|---|---|
| upper | `A–Z` |
| lower | `a–z` |
| digits | `0–9` |
| symbols | `` !#$%&()*+,-./:;<=>?@[]^_{\|}~ `` (28): ASCII punctuation without space, `'`, `"`, `` ` `` and `\`, so a value needs no escaping inside single quotes (shell, YAML) or double quotes (JSON, YAML, `.env`); in a shell's double quotes `$` and `!` still expand |

"Avoid look-alikes" removes `I l 1 | O 0 o` from every class. The alphabet is the concatenation of
the enabled classes (after removal). Length `L` is 8–128 (default 20; all four classes, look-alikes
allowed). A candidate of `L` uniform draws from the alphabet is kept only if every enabled class
occurs in it; otherwise the whole string is drawn again (no forced positions, so the result is
uniform over all valid strings; at most 10,000 attempts: the worst valid case, 8 characters with
all four classes and no look-alikes (24 + 24 + 8 + 27 = 83 characters), succeeds 43.7% of the time
by inclusion–exclusion, so all attempts fail with probability below 10^−2495). Refused: no class enabled (`no_classes`), `L` below the number of classes (`too_short`,
reachable only through the API), `L` outside 8–128 (`length`).

**Passphrases.** Words from the EFF large wordlist (7,776 words, indices `11111`–`66666`,
CC BY 3.0 US, see the README), `internal/passgen/eff_large_wordlist.txt`, byte for byte as
published (SHA-256 `addd35536511597a02fa0a9ff1e5284677b8883b83e986e43f15a3db996b903e`, pinned in
the Go and web tests together with the format: 7,776 lines in dice order, unique words of
`[a-z-]`). 3–20 words (default 6), each a uniform draw, joined by `-` (default), space, `.`, `_` or
nothing. "Capitalise" upper-cases each word's first letter. "Add a digit": after the words, a
uniform position `p ∈ [0, words)` and then a digit `d ∈ [0, 10)`; `d` is appended to word `p`.

**Entropy** (log2 of the number of equally likely outcomes; the generator draws uniformly from
exactly that set):

* Characters, alphabet size `N`, enabled classes with sizes `n_i`, `n_S = Σ_{i∈S} n_i`: by
  inclusion–exclusion `Σ_S (−1)^|S| (N − n_S)^L` strings contain every class, so
  `bits = L·log2(N) + log2(Σ_S (−1)^|S| ((N − n_S)/N)^L)`, summing over the subsets in bitmask
  order (the same floating-point steps in both languages; fixture tolerance 1e-9). Defaults:
  129.69 bits.
* Passphrases: `words·log2(7776)`, plus `log2(10) + log2(words)` with "add a digit". Default:
  77.55 bits. Capitalisation and the separator add nothing (they are fixed choices). Without a
  separator the figure is an upper bound: the EFF list is not prefix-free, so a few concatenations
  can be split more than one way.
* Shown rounded **down** (never overstated): in the UI, "Strength ≈ 129 bits" describes the
  password in the field while it is the one generated there with the current options; otherwise
  (before generating, after editing it, or after changing the options, which both targets share)
  the line reads "New passwords ≈ 129 bits". The CLI prints `about 129 bits`.

**Web UI** (`web/src/components/generator.tsx`).
* The generated value fills the field and stays editable; it counts toward the text limit like
  typed text. Copy appears after generating (its space is reserved, hidden and `inert` until
  then). The link password field switches to visible text when filled.
* Text the user typed (anything other than the last generated value) is never replaced silently:
  the button row swaps, in place, for "Replace your text with a new password? Replace / Keep"
  (focus moves to Replace; Keep or Escape returns it to Generate). No `window.confirm`.
* Options (behind an "Options" disclosure, `aria-expanded`, opened only by the user): kind
  (radio group, arrow keys), length or words, classes and look-alikes, separator, capitalise,
  add a digit. Impossible options disable Generate and the status line says why. Both targets
  share one set of options, remembered in `localStorage["hush:generator"]` (§3.1; only valid
  options, never a value; malformed fields fall back to the defaults).
* After generating, a polite live region announces where the value went and its strength; focus
  stays on the button.
* No layout shift: the button row and the question share one slot sized to the larger; the status
  line (strength, option problem, "Loading the word list…", word list error) reserves the height
  of its longest variant, each reserved in the style it is shown in (errors are bolder); both kinds' option layers share one slot. Tap targets ≥ 44 px; inputs
  16 px.
* The word list is a separate file (`assets/wordlist-<hash>.txt`, ≈ 63 KB, ≈ 25 KB gzipped)
  fetched only when the passphrase kind is chosen or used, with Subresource Integrity (§2.12). It
  starts with the CC BY 3.0 US attribution (`#` lines: EFF, the source URL, the licence's name and
  URI, the change made), inside the hashed and integrity-checked bytes, so it travels with the file
  to any host; then one word per line (the dice numbers are dropped). The served text is pinned by
  SHA-256 in `web/src/lib/wordlist.test.ts`; the in-repo EFF file stays byte for byte as published.
  The app skips the `#` lines and checks 7,776 unique words before use. A load that has not
  finished after 20 s is aborted. A load, integrity or timeout failure shows "The word list couldn't
  be loaded. Try again, or choose Characters." and keeps the field as it was; it is not remembered,
  so the next Generate tries again, and any change to the options clears the message. The words are
  English in every UI language (the German hint says so).
* The field may change while the word list loads (the user types). Generate remembers what the
  field held when it was pressed and fills only if it still holds that; otherwise it keeps the text
  and shows the "Replace …?" question without moving focus (the next keystroke must not answer
  it), announced politely.

## 5. Events (audit log + webhooks + metrics)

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
