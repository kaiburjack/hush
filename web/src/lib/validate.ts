/**
 * Defensive checks on data that comes from the server or from secret metadata (W5): file names
 * and MIME types from the (sender-controlled) envelope, download locations, and the shapes of the
 * API responses the app depends on. Everything here is pure and synchronous.
 */
import { UiError } from "../i18n/errors";

/* ---------- File names ---------- */

export const FALLBACK_FILE_NAME = "hush-download.bin";
const MAX_NAME_BYTES = 255;

const SLASH_LOOKALIKES = /[∕⁄／⧸╱⧵﹨＼]/gu;
/**
 * Characters that are dropped from a name: C0/C1 controls and DEL, format characters (Cf:
 * bidi overrides and isolates, zero-width joiners, BOM, soft hyphen, …), line/paragraph
 * separators, private-use, unassigned code points and lone surrogates.
 */
const DROP = /[\p{Cc}\p{Cf}\p{Zl}\p{Zp}\p{Co}\p{Cn}\p{Cs}]/gu;
/** Reserved on Windows (and ':' is an alternate-data-stream / old macOS separator). */
const RESERVED = /[<>:"|?*]/g;

function isWindowsDeviceName(name: string): boolean {
  const dot = name.indexOf(".");
  const stem = (dot >= 0 ? name.slice(0, dot) : name).replace(/ +$/, "").toUpperCase();
  if (["CON", "PRN", "AUX", "NUL", "CONIN$", "CONOUT$"].includes(stem)) return true;
  const cp = [...stem];
  return cp.length === 4 && (stem.startsWith("COM") || stem.startsWith("LPT")) && /^[0-9¹²³]$/.test(cp[3]!);
}

const utf8Length = (s: string) => new TextEncoder().encode(s).length;

/** Shortens to at most MAX_NAME_BYTES of UTF-8, keeping a short extension and whole code points. */
function capLength(name: string): string {
  if (utf8Length(name) <= MAX_NAME_BYTES) return name;
  const dot = name.lastIndexOf(".");
  const ext = dot > 0 && name.length - dot <= 16 ? name.slice(dot) : "";
  let stem = [...(ext ? name.slice(0, dot) : name)];
  while (stem.length > 0 && utf8Length(stem.join("") + ext) > MAX_NAME_BYTES) stem = stem.slice(0, -1);
  return stem.join("") + ext;
}

/**
 * A name that is safe to save a download under, from the sender-controlled metadata (a port of the
 * CLI's safeFileName, cmd/hush-cli/open.go, but repairing instead of refusing): only the last
 * path component; no controls, bidi/format characters or slash look-alikes; no Windows-reserved
 * characters or device names; no leading dots or dashes (hidden files, options); no trailing dots
 * or spaces; at most 255 bytes. Returns FALLBACK_FILE_NAME when nothing usable is left.
 */
export function safeFileName(name: unknown): string {
  if (typeof name !== "string") return FALLBACK_FILE_NAME;
  let n = name.replace(DROP, "").replace(SLASH_LOOKALIKES, "").replace(/\\/g, "/");
  n = n.split("/").filter((p) => p !== "").pop() ?? "";
  n = n.replace(RESERVED, "_").trim().replace(/[.\s]+$/u, "");
  // Leading dots and dashes become underscores (".bashrc" → "_bashrc", "-rf" → "_rf").
  const lead = n.search(/[^.-]/);
  n = "_".repeat(lead < 0 ? n.length : lead) + (lead < 0 ? "" : n.slice(lead));
  if (isWindowsDeviceName(n)) n = "_" + n;
  n = capLength(n);
  return n === "" ? FALLBACK_FILE_NAME : n;
}

/* ---------- MIME types ---------- */

export const SAFE_DEFAULT_MIME = "application/octet-stream";
const MIME_RE = /^[a-z0-9][a-z0-9!#$&^_.+-]{0,126}\/[a-z0-9][a-z0-9!#$&^_.+-]{0,126}$/;
/** Types a browser would render or run as active content on our origin if the blob were opened. */
const ACTIVE = new Set([
  "text/html",
  "application/xhtml+xml",
  "image/svg+xml",
  "text/xml",
  "application/xml",
  "text/xsl",
  "application/xslt+xml",
  "text/javascript",
  "application/javascript",
  "application/ecmascript",
  "text/ecmascript",
  "application/x-javascript",
  "text/x-javascript",
  "application/wasm",
  "multipart/x-mixed-replace",
]);

/** A plain `type/subtype` (no parameters) that is never active content; else application/octet-stream. */
export function safeMime(mime: unknown): string {
  if (typeof mime !== "string") return SAFE_DEFAULT_MIME;
  const m = mime.trim().toLowerCase();
  if (!MIME_RE.test(m) || ACTIVE.has(m) || m.endsWith("+xml") || m.includes("javascript")) return SAFE_DEFAULT_MIME;
  return m;
}

/* ---------- URLs ---------- */

/** Any ASCII control character (browsers silently strip tab, CR and LF from URLs) or a backslash. */
export const UNSAFE_URL_CHARS = /[\u0000-\u001f\u007f\\]/;

export function pageOrigin(): string {
  try {
    return globalThis.location?.origin && globalThis.location.origin !== "null" ? globalThis.location.origin : "http://localhost";
  } catch {
    return "http://localhost";
  }
}

/**
 * The server's download location, only if it is a path under /api/secrets/ on `origin` (the
 * API's origin: the page's own unless the UI is hosted separately). Relative values resolve
 * against `origin`; any other origin is refused. Returns the normalized path (with query) to
 * request on that origin, or null.
 */
export function safeDownloadPath(url: unknown, origin = pageOrigin()): string | null {
  if (typeof url !== "string" || url === "" || UNSAFE_URL_CHARS.test(url)) return null;
  let u: URL;
  try {
    u = new URL(url, origin);
  } catch {
    return null;
  }
  if (u.origin !== origin || u.username || u.password) return null;
  if (!u.pathname.startsWith("/api/secrets/") || u.pathname.includes("/../") || /%2f|%5c/i.test(u.pathname)) return null;
  return u.pathname + u.search;
}

/* ---------- Response shapes ---------- */

type Obj = Record<string, unknown>;
const isObj = (v: unknown): v is Obj => typeof v === "object" && v !== null && !Array.isArray(v);
const isStr = (v: unknown): v is string => typeof v === "string";
const isBool = (v: unknown): v is boolean => typeof v === "boolean";
const isCount = (v: unknown): v is number => typeof v === "number" && Number.isSafeInteger(v) && v >= 0;
const optional = <T>(check: (v: unknown) => v is T) => (v: unknown) => v === undefined || v === null || check(v);
const isStrOrNull = (v: unknown) => v === null || v === undefined || isStr(v);

type Spec = Record<string, (v: unknown) => boolean>;

function check<T>(value: unknown, spec: Spec, what: string): T {
  if (!isObj(value)) throw unexpected(what, "not an object");
  for (const [k, ok] of Object.entries(spec)) {
    if (!ok(value[k])) throw unexpected(what, k);
  }
  return value as T;
}

/**
 * The server answered, but not with what the app needs (old or incompatible server, a proxy's
 * HTML page, tampering). A UiError created at throw time (not a subclass: api.ts and the i18n
 * module import each other, so nothing here may extend UiError at module load).
 */
export function unexpectedResponse(detail: string): UiError<"validation.unexpectedResponse"> {
  const e = new UiError("validation.unexpectedResponse");
  Object.defineProperty(e, "detail", { value: detail });
  return e;
}

export function isUnexpectedResponse(e: unknown): boolean {
  return e instanceof UiError && e.key === "validation.unexpectedResponse";
}

const unexpected = (what: string, field: string) => unexpectedResponse(`${what}: ${field}`);

const isOptObj = (v: unknown) => v === undefined || v === null || isObj(v);

export function validateConfig<T>(v: unknown): T {
  const c = check<Obj>(v, {
    appName: isStr,
    auth: isObj,
    limits: isObj,
    features: isObj,
    theme: isOptObj,
    policy: isOptObj,
    ui: isOptObj,
    timeouts: isOptObj,
    user: (u) => u === null || u === undefined || (isObj(u) && isStr(u.email)),
    prefetchSecret: optional(isBool),
  }, "config");
  check(c.auth, { enabled: isBool, loginUrl: isStr, logoutUrl: isStr, requireForCreate: isBool }, "config.auth");
  check(c.limits, {
    maxSecretBytes: isCount,
    maxSecretBytesSignedIn: optional(isCount),
    maxFileBytes: isCount,
    expiries: (e) => Array.isArray(e) && e.every(isCount),
    defaultExpiry: isCount,
    maxExpiry: isCount,
    allowCustomExpiry: isBool,
  }, "config.limits");
  check(c.features, { files: isBool, requests: isBool, receipts: isBool, readOnly: isBool }, "config.features");
  return v as T;
}

export function validateSecretStatus<T>(v: unknown): T {
  return check<T>(v, {
    oneTime: isBool,
    hasFile: isBool,
    fileSize: isCount,
    passwordProtected: isBool,
    expiresAt: isStr,
    ready: isBool,
    requireAuth: optional(isBool),
    restricted: optional(isBool),
  }, "secret status");
}

export function validateOpenSecret<T>(v: unknown): T {
  return check<T>(v, {
    ciphertext: isStr,
    oneTime: isBool,
    hasFile: isBool,
    fileSize: isCount,
    passwordProtected: optional(isBool),
    downloadUrl: isStrOrNull,
    downloadToken: isStrOrNull,
  }, "open");
}

const REQUEST_STATUSES = ["open", "fulfilling", "fulfilled", "cancelled", "expired"];
const RECEIPT_STATUSES = ["pending", "viewed", "burned", "expired", "revoked"];

export function validatePublicRequest<T>(v: unknown): T {
  return check<T>(v, {
    id: isStr,
    label: isStr,
    note: optional(isStr),
    publicKey: isStr,
    expiresAt: isStr,
    status: (s) => isStr(s) && REQUEST_STATUSES.includes(s),
    requestedBy: isStrOrNull,
  }, "request");
}

export function validateRequestResponse<T>(v: unknown): T {
  return check<T>(v, {
    status: (s) => isStr(s) && REQUEST_STATUSES.includes(s),
    secretId: isStrOrNull,
    ephemeralPublicKey: isStrOrNull,
    fulfilledAt: isStrOrNull,
  }, "request response");
}

const RECEIPT_SPEC: Spec = {
  secretId: isStr,
  createdAt: isStr,
  expiresAt: isStr,
  oneTime: isBool,
  hasFile: isBool,
  status: (s) => isStr(s) && RECEIPT_STATUSES.includes(s),
  views: isCount,
  firstViewedAt: isStrOrNull,
  lastViewedAt: isStrOrNull,
};

/** POST /api/secrets */
export function validateCreateSecret<T>(v: unknown): T {
  return check<T>(v, {
    id: isStr,
    expiresAt: isStr,
    receiptToken: isStrOrNull,
    uploadToken: isStrOrNull,
    restricted: optional(isBool),
  }, "create secret");
}

/** POST /api/requests */
export function validateCreateRequest<T>(v: unknown): T {
  return check<T>(v, { id: isStr, expiresAt: isStr, manageToken: isStr }, "create request");
}

/** POST /api/requests/{id}/response */
export function validateRespond<T>(v: unknown): T {
  return check<T>(v, { secretId: isStr, uploadToken: isStrOrNull }, "respond");
}

/** A list answer ({items: [...]}) whose every item passes `spec`. */
function checkList<T>(v: unknown, spec: Spec, what: string): T {
  const o = check<Obj>(v, { items: Array.isArray }, what);
  (o.items as unknown[]).forEach((item, i) => check(item, spec, `${what}[${i}]`));
  return v as T;
}

/** GET /api/me/secrets */
export function validateMySecrets<T>(v: unknown): T {
  return checkList<T>(v, RECEIPT_SPEC, "my secrets");
}

/** GET /api/me/requests */
export function validateMyRequests<T>(v: unknown): T {
  return checkList<T>(v, {
    id: isStr,
    label: isStr,
    status: (s) => isStr(s) && REQUEST_STATUSES.includes(s),
    createdAt: isStr,
    expiresAt: isStr,
    fulfilledAt: isStrOrNull,
  }, "my requests");
}

export function validateReceipt<T>(v: unknown): T {
  return check<T>(v, RECEIPT_SPEC, "receipt");
}

