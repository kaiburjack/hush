/** Typed client for the Hush HTTP API (docs/DESIGN.md §2). */
import {
  UNSAFE_URL_CHARS,
  pageOrigin,
  unexpectedResponse,
  validateConfig,
  validateCreateRequest,
  validateCreateSecret,
  validateMyRequests,
  validateMySecrets,
  validateOpenSecret,
  validatePublicRequest,
  validateReceipt,
  validateRequestResponse,
  validateRespond,
  validateSecretStatus,
} from "./lib/validate";
import { UiError } from "./i18n/errors";
import { RUNTIME_CONFIG_URL, apiBase, apiUrl, credentialsFor, parseApiUrl, setApiBase } from "./lib/apiBase";
import { BUILD_HEADER, buildWatcher, observeBuild } from "./lib/buildWatch";

export interface User {
  email: string;
  name?: string;
  /** The identity provider vouched for the email at login (§4.3). */
  emailVerified?: boolean;
}

export interface Policy {
  minExpiry: number;
  forceExpiry: number | null;
  defaultOneTime: boolean;
  forceOneTime: boolean;
  forceGeneratedKey: boolean;
  defaultReadReceipt: boolean;
  disableOneClickLink: boolean;
  /** When false the status endpoint answers 404 for everything: open directly (W2). */
  prefetchSecret: boolean;
}

export interface UIFlags {
  helpPage: boolean;
  themeSwitcher: boolean;
  languageSwitcher: boolean;
  hideAppName: boolean;
  /** `ui.password_generator`: "Generate password" on the create page (absent from older servers: on). */
  passwordGenerator: boolean;
  privacyNoticeUrl: string | null;
  imprintUrl: string | null;
}

export const DEFAULT_POLICY: Policy = {
  minExpiry: 60,
  forceExpiry: null,
  defaultOneTime: true,
  forceOneTime: false,
  forceGeneratedKey: false,
  defaultReadReceipt: true,
  disableOneClickLink: false,
  prefetchSecret: true,
};

export const DEFAULT_UI: UIFlags = {
  helpPage: true,
  themeSwitcher: true,
  languageSwitcher: true,
  hideAppName: false,
  passwordGenerator: true,
  privacyNoticeUrl: null,
  imprintUrl: null,
};

export interface AppConfig {
  appName: string;
  logoUrl: string | null;
  theme: {
    primary?: string;
    accent?: string;
    mode?: "system" | "light" | "dark";
    /** Absolute (on the API) when the UI is hosted separately. */
    customCss?: string | null;
    faviconUrl?: string | null;
  };
  footer: string | null;
  auth: {
    enabled: boolean;
    loginUrl: string;
    logoutUrl: string;
    requireForCreate: boolean;
    requireForAll?: boolean;
    logoutRedirect?: boolean;
  };
  limits: {
    /** Envelope limit for a new secret by this caller (signed-out callers may get a smaller one). */
    maxSecretBytes: number;
    /** Envelope limit for signed-in creators and for request replies (absent on older servers). */
    maxSecretBytesSignedIn?: number;
    maxFileBytes: number;
    expiries: number[];
    defaultExpiry: number;
    maxExpiry: number;
    allowCustomExpiry: boolean;
  };
  features: {
    files: boolean;
    requests: boolean;
    receipts: boolean;
    readOnly: boolean;
    restrictedRecipients?: boolean;
    emailCodes?: boolean;
    notifications?: boolean;
    maxNoteLength?: number;
    /** Max request label length in Unicode code points (default 100). */
    maxLabelLength?: number;
  };
  user: User | null;
  /** Base for generated share links (split deployments). Null: the browser origin. */
  linksUrl?: string | null;
  /** The API's own origin (public_url), when the server has one. */
  apiUrl?: string | null;
  policy: Policy;
  ui: UIFlags;
  /** Server I/O deadlines; the client waits a little longer than these (W1). */
  timeouts?: Partial<Timeouts>;
  /** Yopass --prefetch-secret. Older servers send it under `policy` or not at all (= true). */
  prefetchSecret?: boolean;
}

export interface Timeouts {
  /** The server's own budget for one API call. */
  apiMs: number;
  /** The server aborts a file transfer after this long without progress. */
  transferIdleMs: number;
}

export interface CreateSecretRequest {
  ciphertext: string;
  expiresIn: number;
  oneTime: boolean;
  passwordProtected: boolean;
  hasFile: boolean;
  fileSize: number;
  /** Omitted: the server's policy.defaultReadReceipt. */
  receipt?: boolean;
  requireAuth?: boolean;
  recipient?: string;
  notify?: boolean;
  notifyLabel?: string;
}

export interface CreateSecretResponse {
  id: string;
  expiresAt: string;
  receiptToken: string | null;
  uploadToken: string | null;
  restricted?: boolean;
}

export interface SecretStatus {
  id: string;
  oneTime: boolean;
  hasFile: boolean;
  fileSize: number;
  passwordProtected: boolean;
  expiresAt: string;
  ready: boolean;
  requireAuth?: boolean;
  restricted?: boolean;
}

export interface OpenSecretResponse {
  ciphertext: string;
  oneTime: boolean;
  hasFile: boolean;
  fileSize: number;
  passwordProtected: boolean;
  downloadUrl: string | null;
  /** Sent as X-Download-Token when fetching downloadUrl. */
  downloadToken: string | null;
}

export type ReceiptStatus = "pending" | "viewed" | "burned" | "expired" | "revoked";

export interface Receipt {
  id?: string;
  secretId: string;
  createdAt: string;
  expiresAt: string;
  oneTime: boolean;
  hasFile: boolean;
  status: ReceiptStatus;
  views: number;
  firstViewedAt: string | null;
  lastViewedAt: string | null;
  viewerEmail?: string | null;
  accessMethod?: "oidc" | "email_code" | null;
}

/**
 * "fulfilling": a reply with a file was accepted, but its file hasn't finished uploading. It
 * becomes "fulfilled" when the file is stored, or "open" again when the upload never completes.
 */
export type RequestStatus = "open" | "fulfilling" | "fulfilled" | "cancelled" | "expired";

export interface CreateRequestResponse {
  id: string;
  expiresAt: string;
  manageToken: string;
}

export interface PublicRequest {
  id: string;
  label: string;
  /** Encrypted with the label key, like the label ("" when absent). */
  note?: string;
  publicKey: string;
  expiresAt: string;
  status: RequestStatus;
  requestedBy: string | null;
  /** Request key format version (2: hybrid P-256 + ML-KEM-768). */
  keyVersion?: number;
}

export interface RequestResponseInfo {
  status: RequestStatus;
  secretId: string | null;
  ephemeralPublicKey: string | null;
  fulfilledAt: string | null;
}

export interface MyRequest {
  id: string;
  label: string;
  status: RequestStatus;
  createdAt: string;
  expiresAt: string;
  fulfilledAt: string | null;
}

export type ErrorCode =
  | "bad_request"
  | "not_found"
  | "unauthorized"
  | "forbidden"
  | "too_large"
  | "read_only"
  | "not_ready"
  | "conflict"
  | "rate_limited"
  | "internal"
  | "network"
  | "recipient_required"
  | "not_recipient"
  | "invalid_code"
  /** The client gave up waiting (no answer, or a transfer stalled). */
  | "timeout"
  /** The user cancelled (upload/download). */
  | "cancelled"
  /** 503 on open: the secret may or may not have been consumed. Never retried. */
  | "outcome_unknown"
  /** 507: the server's storage is full. */
  | "storage_full"
  /** 502/503/504: the server is draining, restarting or overloaded. */
  | "unavailable"
  /** 412 on a request reply: the requester replaced their key since the request was fetched. */
  | "key_changed"
  /** 429 from a quota (bytes per hour, live secrets/requests), not the request rate. */
  | "quota_exceeded"
  /** 409 on upload: this secret's file is already uploaded. */
  | "already_uploaded"
  /** 409 on upload: an earlier upload attempt is still being cleaned up (comes with Retry-After). */
  | "upload_in_progress"
  /** 408 on upload: the transfer was slower than the server's minimum rate. */
  | "too_slow";

const KNOWN_CODES = new Set<string>([
  "bad_request", "not_found", "unauthorized", "forbidden", "too_large", "read_only", "not_ready", "conflict",
  "rate_limited", "internal", "recipient_required", "not_recipient", "invalid_code", "outcome_unknown",
  "storage_full", "unavailable", "key_changed", "quota_exceeded", "already_uploaded", "upload_in_progress",
  "too_slow",
]);
/** Server spellings that mean the same as one of ours. */
const CODE_ALIASES: Record<string, ErrorCode> = {
  insufficient_storage: "storage_full",
  draining: "unavailable",
  shutting_down: "unavailable",
  service_unavailable: "unavailable",
  too_many_requests: "rate_limited",
  restricted: "not_recipient",
};

export class ApiError extends Error {
  readonly status: number;
  readonly code: ErrorCode;
  /** Seconds from the Retry-After header (429/503), when the server sent one. */
  readonly retryAfter: number | null;
  /**
   * The answer carried no error code we know (e.g. a proxy's HTML 502/504 page): the code was
   * guessed from the status alone, so it says nothing about what the server did.
   */
  readonly uncoded: boolean;
  constructor(status: number, code: ErrorCode, message: string, retryAfter: number | null = null, uncoded = false) {
    super(message);
    this.name = "ApiError";
    this.status = status;
    this.code = code;
    this.retryAfter = retryAfter;
    this.uncoded = uncoded;
  }
}

/**
 * A gateway error (502/503/504 without one of our codes) on a call that changes something: a
 * proxy answered, so whether the server acted is unknown.
 */
export function isGatewayFailure(e: unknown): boolean {
  return e instanceof ApiError && e.uncoded && (e.status === 502 || e.status === 503 || e.status === 504);
}

const CLIENT_HEADER = { "X-Hush-Client": "1" };

const fallbackCodes: Record<number, ErrorCode> = {
  400: "bad_request",
  401: "unauthorized",
  403: "forbidden",
  404: "not_found",
  408: "too_slow",
  409: "conflict",
  412: "key_changed",
  413: "too_large",
  429: "rate_limited",
  502: "unavailable",
  503: "unavailable",
  504: "unavailable",
  507: "storage_full",
};

/* ---------- Timeouts (W1) ---------- */

export const DEFAULT_TIMEOUTS: Timeouts = { apiMs: 90_000, transferIdleMs: 60_000 };
/** The client waits longer than the server, so the server's own (clearer) error wins the race. */
export const API_GRACE_MS = 15_000;
export const TRANSFER_GRACE_MS = 30_000;
let timeouts: Timeouts = { ...DEFAULT_TIMEOUTS };

const positive = (v: unknown): v is number => typeof v === "number" && Number.isFinite(v) && v > 0;

/** Adopts the server's deadlines from /api/config (missing or invalid values keep the defaults). */
export function setTimeouts(t: Partial<Timeouts> | null | undefined) {
  timeouts = {
    apiMs: positive(t?.apiMs) ? Math.min(t.apiMs, 3_600_000) : DEFAULT_TIMEOUTS.apiMs,
    transferIdleMs: positive(t?.transferIdleMs) ? Math.min(t.transferIdleMs, 3_600_000) : DEFAULT_TIMEOUTS.transferIdleMs,
  };
}
/** An API call is abandoned after this long. */
export const apiDeadlineMs = () => timeouts.apiMs + API_GRACE_MS;
/** A transfer is abandoned after this long without progress. */
export const transferIdleMs = () => timeouts.transferIdleMs + TRANSFER_GRACE_MS;

/* ---------- Retries (idempotent GETs only) ---------- */

export const MAX_RETRIES = 2;
export const RETRY_BASE_MS = 300;
export const RETRY_CAP_MS = 4_000;
/** A Retry-After longer than this isn't waited out automatically; the user sees the wait instead. */
export const RETRY_AFTER_CAP_S = 30;
const RETRY_STATUSES = new Set([429, 502, 503, 504]);

/** Retry-After as seconds: delta-seconds or an HTTP date (RFC 9110 §10.2.3). Null when absent or invalid. */
export function parseRetryAfter(value: string | null | undefined, now = Date.now()): number | null {
  if (value == null) return null;
  const v = value.trim();
  if (v === "") return null;
  if (/^\d+$/.test(v)) return Math.min(Number(v), 86_400 * 365);
  // HTTP dates start with a day name ("Sun, 06 Nov 1994 08:49:37 GMT" and the obsolete forms).
  if (!/^[A-Za-z]{3}/.test(v)) return null;
  const t = Date.parse(v);
  if (Number.isNaN(t)) return null;
  return Math.max(0, Math.ceil((t - now) / 1000));
}

/** Whether an error from an idempotent GET may be retried automatically. */
export function isRetryable(e: unknown): boolean {
  return e instanceof ApiError && (e.code === "network" || RETRY_STATUSES.has(e.status)) && e.code !== "outcome_unknown" && e.code !== "quota_exceeded";
}

/**
 * Delay before retry number `attempt` (0-based): full-jitter exponential backoff, but never
 * sooner than Retry-After. Null when Retry-After asks for more than RETRY_AFTER_CAP_S.
 */
export function retryDelay(attempt: number, retryAfter: number | null, random = Math.random): number | null {
  const backoff = random() * Math.min(RETRY_CAP_MS, RETRY_BASE_MS * 2 ** attempt);
  if (retryAfter == null) return backoff;
  if (retryAfter > RETRY_AFTER_CAP_S) return null;
  return Math.max(backoff, retryAfter * 1000);
}

function sleep(ms: number, signal?: AbortSignal): Promise<void> {
  return new Promise((resolve, reject) => {
    if (signal?.aborted) return reject(cancelled());
    const t = setTimeout(() => {
      signal?.removeEventListener("abort", onAbort);
      resolve();
    }, ms);
    const onAbort = () => {
      clearTimeout(t);
      reject(cancelled());
    };
    signal?.addEventListener("abort", onAbort, { once: true });
  });
}

const cancelled = () => new ApiError(0, "cancelled", "Cancelled.");
const timedOut = (what = "The server didn't respond in time.") => new ApiError(0, "timeout", what);

/** Our code for the server's code, or null when it sent none we know. */
function knownCode(code: unknown): ErrorCode | null {
  if (typeof code !== "string") return null;
  if (KNOWN_CODES.has(code)) return code as ErrorCode;
  if (Object.hasOwn(CODE_ALIASES, code)) return CODE_ALIASES[code]!;
  return null;
}

function errorFromBody(status: number, bodyText: string, retryAfter: string | null): ApiError {
  let message = `Request failed (${status})`;
  let code: unknown;
  try {
    const body = JSON.parse(bodyText) as { error?: string; code?: string; status?: string };
    if (typeof body.error === "string") message = body.error;
    code = body.code ?? body.status;
  } catch {
    /* non-JSON error body */
  }
  const known = knownCode(code);
  return new ApiError(
    status,
    known ?? fallbackCodes[status] ?? (status >= 500 ? "internal" : "bad_request"),
    message,
    parseRetryAfter(retryAfter),
    known === null,
  );
}

async function toApiError(res: Response): Promise<ApiError> {
  let text = "";
  try {
    text = await res.text();
  } catch {
    /* body unreadable */
  }
  return errorFromBody(res.status, text, res.headers.get("Retry-After"));
}

export interface CallOptions {
  body?: unknown;
  headers?: Record<string, string>;
  signal?: AbortSignal;
}

/** One HTTP attempt with a deadline (AbortController); the deadline covers reading the body too. */
async function attempt<T>(method: string, url: string, opts: CallOptions): Promise<T> {
  const headers: Record<string, string> = { Accept: "application/json", ...opts.headers };
  if (method !== "GET" && method !== "HEAD") Object.assign(headers, CLIENT_HEADER);
  if (opts.body !== undefined) headers["Content-Type"] = "application/json";
  const ac = new AbortController();
  let expired = false;
  const timer = setTimeout(() => {
    expired = true;
    ac.abort();
  }, apiDeadlineMs());
  const onAbort = () => ac.abort();
  opts.signal?.addEventListener("abort", onAbort, { once: true });
  const failed = () =>
    expired
      ? timedOut()
      : opts.signal?.aborted
        ? cancelled()
        : new ApiError(0, "network", "Can't reach the server. Check your connection and try again.");
  // A write in flight (its answer may be the only copy of a new link): no reload until it's done.
  const release = method === "GET" || method === "HEAD" ? null : buildWatcher().hold();
  try {
    if (opts.signal?.aborted) throw cancelled();
    let res: Response;
    try {
      res = await fetch(url, {
        method,
        headers,
        body: opts.body !== undefined ? JSON.stringify(opts.body) : undefined,
        credentials: credentialsFor(url),
        cache: "no-store",
        referrerPolicy: "no-referrer",
        signal: ac.signal,
      });
    } catch {
      throw failed();
    }
    observeBuild(res.headers.get(BUILD_HEADER));
    let text: string;
    try {
      text = await res.text();
    } catch {
      throw failed();
    }
    if (!res.ok) throw errorFromBody(res.status, text, res.headers.get("Retry-After"));
    if (res.status === 204 || !text) return undefined as T;
    // 202 and other bodiless answers: don't fail on an empty body.
    try {
      return JSON.parse(text) as T;
    } catch {
      throw unexpectedResponse(`${method} ${url}: not JSON`);
    }
  } finally {
    clearTimeout(timer);
    opts.signal?.removeEventListener("abort", onAbort);
    release?.();
  }
}

/**
 * Calls the API. Only GETs (all of which are idempotent reads) are retried, at most MAX_RETRIES
 * times, on network errors and 429/502/503/504. Everything else (create, open, codes, deletes,
 * replies, key replacement) is never retried automatically: a lost answer may hide a success.
 */
async function call<T>(method: string, path: string, opts: CallOptions = {}, url = apiUrl(path)): Promise<T> {
  const retries = method === "GET" ? MAX_RETRIES : 0;
  for (let n = 0; ; n++) {
    try {
      return await attempt<T>(method, url, opts);
    } catch (e) {
      if (n >= retries || !isRetryable(e)) throw e;
      const delay = retryDelay(n, (e as ApiError).retryAfter);
      if (delay === null) throw e;
      await sleep(delay, opts.signal);
    }
  }
}

const enc = encodeURIComponent;

/**
 * Where it is safe to send the browser after sign-out: a same-origin path, or an absolute
 * http(s) URL (the identity provider's end-session endpoint). Anything with ASCII control
 * characters (browsers silently drop tab/CR/LF, so "/\t/evil.com" would become "//evil.com") or
 * backslashes is refused, and relative values must resolve to this origin.
 */
export function safeRedirect(url: string, origin = pageOrigin()): boolean {
  if (typeof url !== "string" || url === "" || UNSAFE_URL_CHARS.test(url)) return false;
  let u: URL;
  try {
    u = new URL(url, origin);
  } catch {
    return false;
  }
  if (u.protocol !== "https:" && u.protocol !== "http:") return false;
  if (u.username || u.password) return false;
  const absolute = /^[a-z][a-z0-9+.-]*:/i.test(url);
  return absolute || u.origin === origin;
}

/* ---------- Runtime config: a separately hosted UI (README "Hosting the UI separately") ---------- */

let runtimeLoad: Promise<void> | null = null;
let runtimeReady = false;

/**
 * Reads /config.json (next to index.html) once and sets the API origin from its `apiUrl`.
 * A 404/410, an answer that isn't JSON (a static host's SPA fallback page), or no `apiUrl`:
 * same-origin mode, exactly as without the file. An invalid `apiUrl` fails closed
 * (boot.badRuntimeConfig): API calls never go anywhere unexpected. A failure isn't remembered,
 * so "Try again" reads the file again.
 */
export function loadRuntimeConfig(): Promise<void> {
  runtimeLoad ??= readRuntimeConfig().then(
    () => {
      runtimeReady = true;
    },
    (e: unknown) => {
      runtimeLoad = null;
      throw e;
    },
  );
  return runtimeLoad;
}

/** Tests: forget the runtime config (back to same-origin mode). */
export function resetRuntimeConfig() {
  runtimeLoad = null;
  runtimeReady = false;
  setApiBase(null);
}

/** Reads the runtime config, retried like any idempotent GET (network errors, 429/502/503/504). */
async function readRuntimeConfig(): Promise<void> {
  for (let n = 0; ; n++) {
    try {
      return await readRuntimeConfigOnce();
    } catch (e) {
      if (n >= MAX_RETRIES || !isRetryable(e)) throw e;
      const delay = retryDelay(n, (e as ApiError).retryAfter);
      if (delay === null) throw e;
      await sleep(delay);
    }
  }
}

async function readRuntimeConfigOnce(): Promise<void> {
  const ac = new AbortController();
  const timer = setTimeout(() => ac.abort(), apiDeadlineMs());
  let res: Response;
  let text: string;
  try {
    res = await fetch(RUNTIME_CONFIG_URL, {
      headers: { Accept: "application/json" },
      credentials: "same-origin",
      cache: "no-store",
      signal: ac.signal,
    });
    text = await res.text();
  } catch {
    throw ac.signal.aborted ? timedOut() : new ApiError(0, "network", "Can't reach the server. Check your connection and try again.");
  } finally {
    clearTimeout(timer);
  }
  if (res.status === 404 || res.status === 410) return setApiBase(null);
  if (!res.ok) throw errorFromBody(res.status, text, res.headers.get("Retry-After"));
  if (!/\bjson\b/i.test(res.headers.get("Content-Type") ?? "")) return setApiBase(null);
  let doc: unknown;
  try {
    doc = JSON.parse(text);
  } catch {
    throw new UiError("boot.badRuntimeConfig");
  }
  if (typeof doc !== "object" || doc === null || Array.isArray(doc)) throw new UiError("boot.badRuntimeConfig");
  const raw = (doc as { apiUrl?: unknown }).apiUrl;
  if (raw === undefined || raw === null || raw === "") return setApiBase(null);
  const origin = parseApiUrl(raw);
  if (!origin) throw new UiError("boot.badRuntimeConfig");
  setApiBase(origin);
}

/**
 * The config a prerendered page carries (internal/server/prerender.go): the server that rendered
 * the page is the API, so it also settles the runtime config (same origin). Taken once: "Try
 * again" and later loads ask the server.
 */
function takeEmbeddedConfig(): unknown {
  if (typeof document === "undefined") return undefined;
  const el = document.getElementById("hush-config");
  if (!(el instanceof HTMLScriptElement) || el.type !== "application/json") return undefined;
  el.remove();
  try {
    return JSON.parse(el.text);
  } catch {
    return undefined;
  }
}

/**
 * /api/config, after the runtime config. Until /config.json has been read, the same-origin
 * request starts alongside it, so the default (embedded) UI pays no extra round trip; it is
 * dropped when the file names another API origin. A prerendered page has it already.
 */
async function loadConfig(): Promise<AppConfig> {
  const embedded = takeEmbeddedConfig();
  if (embedded !== undefined && !runtimeReady && !apiBase()) {
    const cfg = validateConfig<AppConfig>(embedded);
    runtimeLoad = Promise.resolve();
    runtimeReady = true;
    return cfg;
  }
  let early: Promise<unknown> | null = null;
  const ac = new AbortController();
  if (!runtimeReady && !apiBase()) {
    // Pinned to the page's origin: a retry must not go to an API origin learned meanwhile.
    early = call<unknown>("GET", "/api/config", { signal: ac.signal }, "/api/config");
    early.catch(() => undefined);
  }
  try {
    await loadRuntimeConfig();
  } catch (e) {
    ac.abort();
    throw e;
  }
  if (early && !apiBase()) return validateConfig<AppConfig>(await early);
  ac.abort();
  return validateConfig<AppConfig>(await call<unknown>("GET", "/api/config"));
}

export const api = {
  config: loadConfig,

  createSecret: (body: CreateSecretRequest) =>
    call<unknown>("POST", "/api/secrets", { body }).then((v) => validateCreateSecret<CreateSecretResponse>(v)),
  secretStatus: (id: string) =>
    call<unknown>("GET", `/api/secrets/${enc(id)}`).then((v) => validateSecretStatus<SecretStatus>(v)),
  /**
   * Never retried. A proxy's 502/503/504 (no code of ours) leaves open whether the server already
   * handed out and burned the secret, so it is reported as outcome_unknown (M8).
   */
  openSecret: (id: string) =>
    call<unknown>("POST", `/api/secrets/${enc(id)}/open`).then(
      (v) => validateOpenSecret<OpenSecretResponse>(v),
      (e: unknown) => {
        if (isGatewayFailure(e)) {
          const g = e as ApiError;
          throw new ApiError(g.status, "outcome_unknown", g.message, g.retryAfter, true);
        }
        throw e;
      },
    ),

  receipt: (token: string) =>
    call<unknown>("GET", "/api/receipts", { headers: { "X-Receipt-Token": token } }).then((v) => validateReceipt<Receipt>(v)),
  revokeReceipt: (token: string) => call<void>("DELETE", "/api/receipts", { headers: { "X-Receipt-Token": token } }),
  /** Deletes a file secret with its upload token (its creator's "Start over"; no receipt needed). */
  deletePendingSecret: (id: string, uploadToken: string) =>
    call<void>("DELETE", `/api/secrets/${enc(id)}`, { headers: { "X-Upload-Token": uploadToken } }),

  requestCode: (id: string, email: string) => call<unknown>("POST", `/api/secrets/${enc(id)}/code`, { body: { email } }),
  verifyCode: (id: string, email: string, code: string) =>
    call<void>("POST", `/api/secrets/${enc(id)}/code/verify`, { body: { email, code } }),

  createRequest: (body: {
    publicKey: string;
    /** b64u(SHA-256(reply token)): the server checks the responder's X-Reply-Token against it (§1.4). */
    replyVerifier: string;
    label: string;
    note?: string;
    notify?: boolean;
    expiresIn: number;
    responseExpiresIn: number;
  }) => call<unknown>("POST", "/api/requests", { body }).then((v) => validateCreateRequest<CreateRequestResponse>(v)),
  replaceRequestKey: (id: string, manageToken: string, publicKey: string) =>
    call<void>("PUT", `/api/requests/${enc(id)}/key`, { body: { publicKey }, headers: { "X-Request-Token": manageToken } }),
  /** replyToken: derived from the link's label key; without it the server answers not_found (§1.4). */
  getRequest: (id: string, replyToken: string) =>
    call<unknown>("GET", `/api/requests/${enc(id)}`, { headers: { "X-Reply-Token": replyToken } }).then((v) =>
      validatePublicRequest<PublicRequest>(v),
    ),
  respondToRequest: (
    id: string,
    replyToken: string,
    /** keyVersion: from the same fetch that supplied the public key (servers that send one). */
    body: { ciphertext: string; ephemeralPublicKey: string; hasFile: boolean; fileSize: number; keyVersion?: number },
  ) =>
    call<unknown>("POST", `/api/requests/${enc(id)}/response`, { body, headers: { "X-Reply-Token": replyToken } }).then((v) =>
      validateRespond<{ secretId: string; uploadToken: string | null }>(v),
    ),
  requestResponse: (id: string, manageToken: string) =>
    call<unknown>("GET", `/api/requests/${enc(id)}/response`, {
      headers: { "X-Request-Token": manageToken },
    }).then((v) => validateRequestResponse<RequestResponseInfo>(v)),
  cancelRequest: (id: string, manageToken: string) =>
    call<void>("DELETE", `/api/requests/${enc(id)}`, { headers: { "X-Request-Token": manageToken } }),

  mySecrets: () => call<unknown>("GET", "/api/me/secrets").then((v) => validateMySecrets<{ items: Receipt[] }>(v)),
  revokeMySecret: (secretId: string) => call<void>("DELETE", `/api/me/secrets/${enc(secretId)}`),
  myRequests: () => call<unknown>("GET", "/api/me/requests").then((v) => validateMyRequests<{ items: MyRequest[] }>(v)),
  cancelMyRequest: (id: string) => call<void>("DELETE", `/api/me/requests/${enc(id)}`),

  /**
   * Signs out. Returns where to go next: "/" or, with RP-initiated logout (§4.9), the identity
   * provider's end-session URL (only http(s) URLs are accepted), and whether the server ended the
   * session everywhere (`revoked`; null when it didn't say). Gives up after the API deadline.
   */
  async logout(logoutUrl: string): Promise<LogoutResult> {
    const ac = new AbortController();
    const timer = setTimeout(() => ac.abort(), apiDeadlineMs());
    let redirect = "/";
    let revoked: boolean | null = null;
    try {
      const res = await fetch(logoutUrl, {
        method: "POST",
        headers: { ...CLIENT_HEADER, Accept: "application/json" },
        credentials: credentialsFor(logoutUrl),
        referrerPolicy: "no-referrer",
        redirect: "manual",
        signal: ac.signal,
      });
      if (res.ok && (res.headers.get("Content-Type") ?? "").includes("json")) {
        const body = (await res.json()) as { redirect?: unknown; revoked?: unknown } | null;
        if (typeof body?.redirect === "string" && safeRedirect(body.redirect)) redirect = body.redirect;
        if (typeof body?.revoked === "boolean") revoked = body.revoked;
      }
    } catch {
      /* ignore; the reload shows the real state */
    } finally {
      clearTimeout(timer);
    }
    return { redirect, revoked };
  },
};

export interface LogoutResult {
  /** Where to go next. */
  redirect: string;
  /** false: this browser is signed out, but the server couldn't end the session everywhere (M7). */
  revoked: boolean | null;
}

export interface TransferOptions {
  /** Aborting it cancels the transfer (ApiError code "cancelled"). */
  signal?: AbortSignal;
}

/**
 * Uploads an encrypted file with progress (XHR, because fetch has no upload progress).
 *
 * A watchdog aborts the upload when no progress event arrives for transferIdleMs(); a slow
 * upload that keeps moving is never cut off. Once every byte is sent, the server's answer gets
 * the API deadline. Never retried automatically.
 */
export function uploadFile(
  secretId: string,
  uploadToken: string,
  body: Blob,
  onProgress?: (sent: number, total: number) => void,
  { signal }: TransferOptions = {},
): Promise<void> {
  return new Promise((resolve, reject) => {
    if (signal?.aborted) return reject(cancelled());
    const xhr = new XMLHttpRequest();
    let timer: ReturnType<typeof setTimeout> | undefined;
    let settled = false;
    let cause: "timeout" | "cancelled" | null = null;
    const release = buildWatcher().hold();
    const done = (err?: ApiError) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      release();
      signal?.removeEventListener("abort", onAbort);
      if (err) reject(err);
      else resolve();
    };
    const watch = (ms: number) => {
      clearTimeout(timer);
      timer = setTimeout(() => {
        cause = "timeout";
        xhr.abort();
        done(timedOut("The upload stalled: the server stopped accepting data."));
      }, ms);
    };
    const onAbort = () => {
      cause = "cancelled";
      xhr.abort();
      done(cancelled());
    };
    signal?.addEventListener("abort", onAbort, { once: true });

    const url = apiUrl(`/api/secrets/${enc(secretId)}/file`);
    xhr.open("PUT", url);
    // A separately hosted UI: the API is another origin (the upload token authorizes; the
    // session cookie rides along as on every other API call).
    if (credentialsFor(url) === "include") xhr.withCredentials = true;
    xhr.setRequestHeader("X-Hush-Client", "1");
    xhr.setRequestHeader("X-Upload-Token", uploadToken);
    xhr.setRequestHeader("Content-Type", "application/octet-stream");
    xhr.upload.onprogress = (e) => {
      watch(transferIdleMs());
      onProgress?.(e.loaded, e.lengthComputable ? e.total : body.size);
    };
    // All bytes are out: now the server finishes storing them and answers.
    xhr.upload.onload = () => watch(apiDeadlineMs());
    xhr.onerror = () => done(new ApiError(0, "network", "The upload was interrupted. Check your connection and try again."));
    xhr.onabort = () => done(cause === "timeout" ? timedOut() : cancelled());
    xhr.ontimeout = () => done(timedOut());
    xhr.onload = () => {
      observeBuild(xhrHeader(xhr, BUILD_HEADER));
      if (xhr.status >= 200 && xhr.status < 300) done();
      else done(errorFromBody(xhr.status, xhr.responseText, xhr.getResponseHeader("Retry-After")));
    };
    watch(transferIdleMs());
    xhr.send(body);
  });
}

/**
 * One response header of an XHR, or null. Read from getAllResponseHeaders(): getResponseHeader()
 * logs a console error for a cross-origin header the server didn't expose (an older API).
 */
function xhrHeader(xhr: XMLHttpRequest, name: string): string | null {
  const want = name.toLowerCase();
  for (const line of xhr.getAllResponseHeaders().split(/\r?\n/)) {
    const i = line.indexOf(":");
    if (i > 0 && line.slice(0, i).trim().toLowerCase() === want) return line.slice(i + 1).trim();
  }
  return null;
}

/**
 * Wraps a response body so a read that waits longer than `idleMs` fails with a timeout, and the
 * signal cancels it. Only time spent waiting for the network counts, never time the consumer
 * spends decrypting, so a slow but steady download is never aborted.
 */
export function watchStream(
  src: ReadableStream<Uint8Array>,
  idleMs: number,
  abort: () => void,
  signal?: AbortSignal,
): ReadableStream<Uint8Array> {
  const reader = src.getReader();
  let stop: ((e: ApiError) => void) | null = null;
  const onAbort = () => stop?.(cancelled());
  signal?.addEventListener("abort", onAbort, { once: true });
  const cleanup = () => signal?.removeEventListener("abort", onAbort);
  return new ReadableStream<Uint8Array>({
    async pull(ctrl) {
      if (signal?.aborted) {
        cleanup();
        abort();
        reader.cancel().catch(() => undefined);
        ctrl.error(cancelled());
        return;
      }
      let timer: ReturnType<typeof setTimeout> | undefined;
      const interrupted = new Promise<never>((_, reject) => {
        stop = reject;
        timer = setTimeout(() => reject(timedOut("The download stalled: the server stopped sending data.")), idleMs);
      });
      try {
        const r = await Promise.race([reader.read(), interrupted]);
        if (r.done) {
          cleanup();
          ctrl.close();
        } else ctrl.enqueue(r.value);
      } catch (e) {
        cleanup();
        abort();
        reader.cancel().catch(() => undefined);
        ctrl.error(
          e instanceof ApiError
            ? e
            : signal?.aborted
              ? cancelled()
              : new ApiError(0, "network", "The download was interrupted. Check your connection and try again."),
        );
      } finally {
        clearTimeout(timer);
        stop = null;
      }
    },
    cancel(reason) {
      cleanup();
      abort();
      return reader.cancel(reason);
    },
  });
}

/**
 * Starts a streaming download of an encrypted file. The token travels in a header, never in the
 * URL. Stalls (no data for transferIdleMs()) fail with a timeout; never retried automatically
 * (a one-time file's token is single-use).
 */
export async function downloadEncrypted(
  url: string,
  token: string | null,
  { signal }: TransferOptions = {},
): Promise<ReadableStream<Uint8Array>> {
  if (signal?.aborted) throw cancelled();
  const ac = new AbortController();
  let expired = false;
  const timer = setTimeout(() => {
    expired = true;
    ac.abort();
  }, transferIdleMs());
  const onAbort = () => ac.abort();
  signal?.addEventListener("abort", onAbort, { once: true });
  let res: Response;
  try {
    res = await fetch(url, {
      credentials: credentialsFor(url),
      cache: "no-store",
      referrerPolicy: "no-referrer",
      headers: token ? { "X-Download-Token": token } : undefined,
      signal: ac.signal,
    });
  } catch {
    throw expired
      ? timedOut()
      : signal?.aborted
        ? cancelled()
        : new ApiError(0, "network", "The download was interrupted. Check your connection and try again.");
  } finally {
    clearTimeout(timer);
    signal?.removeEventListener("abort", onAbort);
  }
  // (A download runs only while its file secret is revealed, which holds off reloads already.)
  observeBuild(res.headers.get(BUILD_HEADER));
  if (!res.ok) throw await toApiError(res);
  if (!res.body) {
    ac.abort();
    throw new UiError("err.noStreaming");
  }
  return watchStream(res.body, transferIdleMs(), () => ac.abort(), signal);
}
