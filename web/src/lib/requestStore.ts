/**
 * Secret requests created in this browser (docs/DESIGN.md §1.4).
 *
 * localStorage["hush:req:{id}"] holds the requester's private keys (P-256 + ML-KEM-768 seed) and
 * manage token. This is a
 * client-side trust boundary, like Yopass: same-origin scripts and anyone with access to the
 * browser profile can read it. The private key is never put in a URL; it moves between browsers
 * only through explicit export / import.
 */
import { b64uDecode } from "../crypto/encoding";
import { LINK_KEY_BYTES } from "../crypto/envelope";
import { MLKEM_SEED_BYTES, REQUEST_KEY_VERSION, REQUEST_PUBLIC_KEY_BYTES } from "../crypto/request";
import { parseStrictJSONText } from "../crypto/strictjson";
import type { Catalog, MsgKey, Placeholders, TArgs } from "../i18n/core";
import { UiError } from "../i18n/errors";

const PREFIX = "hush:req:";
export const REQUESTS_CHANGED = "hush:requests-changed";

export interface StoredRequest {
  v: 2;
  id: string;
  /** b64u PKCS#8 P-256 private key. */
  privateKey: string;
  /** b64u 64-byte ML-KEM-768 seed (d || z). */
  pqSeed: string;
  /** b64u requestPublicKey: 0x02 || P-256 raw || ML-KEM-768 encapsulation key (1250 bytes). */
  publicKey: string;
  manageToken: string;
  /**
   * b64u 32-byte label key: seals the label and note, and gives the reply token and the reply MAC
   * key (§1.4). Every request has one; a record without one is refused.
   */
  labelKey: string;
  /** Plaintext label, cached locally (the server only has ciphertext). */
  label: string;
  /** Plaintext note, cached locally (optional). */
  note?: string;
  createdAt: string;
  expiresAt: string;
  collected?: boolean;
  cancelled?: boolean;
}

function notify() {
  try {
    window.dispatchEvent(new Event(REQUESTS_CHANGED));
  } catch {
    /* not in a browser */
  }
}

const isString = (v: unknown): v is string => typeof v === "string";
const isDate = (v: unknown): v is string => isString(v) && v.length <= 64 && !Number.isNaN(Date.parse(v));
const ID_RE = /^[A-Za-z0-9_-]{8,64}$/;

function decodesTo(v: string, len?: number): boolean {
  try {
    const b = b64uDecode(v);
    return len === undefined ? b.length > 0 : b.length === len;
  } catch {
    return false;
  }
}

function isRequestPublicKey(v: string): boolean {
  try {
    const b = b64uDecode(v);
    return b.length === REQUEST_PUBLIC_KEY_BYTES && b[0] === REQUEST_KEY_VERSION;
  } catch {
    return false;
  }
}

/** Old (P-256-only) records: kept in storage only so the UI can say they can't be used. */
export function isLegacyRecord(value: unknown): boolean {
  return typeof value === "object" && value !== null && (value as Record<string, unknown>).v === 1;
}

/** Validates an untrusted object (from storage or a paste) as a StoredRequest. */
export function parseStoredRequest(value: unknown): StoredRequest | null {
  if (typeof value !== "object" || value === null) return null;
  const o = value as Record<string, unknown>;
  if (
    o.v !== 2 ||
    !isString(o.id) ||
    !ID_RE.test(o.id) ||
    !isString(o.privateKey) ||
    !decodesTo(o.privateKey) ||
    !isString(o.pqSeed) ||
    !decodesTo(o.pqSeed, MLKEM_SEED_BYTES) ||
    !isString(o.publicKey) ||
    !isRequestPublicKey(o.publicKey) ||
    !isString(o.manageToken) ||
    o.manageToken.length < 16 ||
    !isString(o.labelKey) ||
    !decodesTo(o.labelKey, LINK_KEY_BYTES) ||
    !isString(o.label) ||
    !isDate(o.createdAt) ||
    !isDate(o.expiresAt) ||
    !(o.note === undefined || isString(o.note)) ||
    !(o.collected === undefined || typeof o.collected === "boolean") ||
    !(o.cancelled === undefined || typeof o.cancelled === "boolean")
  ) {
    return null;
  }
  return {
    v: 2,
    id: o.id,
    privateKey: o.privateKey,
    pqSeed: o.pqSeed,
    publicKey: o.publicKey,
    manageToken: o.manageToken,
    labelKey: o.labelKey,
    label: o.label.slice(0, 500),
    ...(isString(o.note) && o.note ? { note: o.note.slice(0, 10000) } : {}),
    createdAt: o.createdAt,
    expiresAt: o.expiresAt,
    ...(o.collected ? { collected: true } : {}),
    ...(o.cancelled ? { cancelled: true } : {}),
  };
}

export function loadRequest(id: string): StoredRequest | null {
  try {
    const raw = localStorage.getItem(PREFIX + id);
    if (!raw) return null;
    const rec = parseStoredRequest(JSON.parse(raw));
    return rec && rec.id === id ? rec : null;
  } catch {
    return null;
  }
}

/** True when this browser only has an old (v1, P-256-only) record for the request. */
export function hasLegacyRequest(id: string): boolean {
  try {
    const raw = localStorage.getItem(PREFIX + id);
    return raw !== null && isLegacyRecord(JSON.parse(raw));
  } catch {
    return false;
  }
}

/**
 * Saves a request. Returns false when the browser refused to store it (storage disabled, full,
 * or some private modes): the caller must not pretend the key is safe.
 */
export function saveRequest(rec: StoredRequest): boolean {
  let ok = true;
  try {
    localStorage.setItem(PREFIX + rec.id, JSON.stringify(rec));
    // Read back: some browsers silently drop writes.
    ok = localStorage.getItem(PREFIX + rec.id) !== null;
  } catch {
    ok = false;
  }
  notify();
  return ok;
}

export function updateRequest(
  id: string,
  patch: Partial<Pick<StoredRequest, "collected" | "cancelled" | "privateKey" | "pqSeed" | "publicKey">>,
): boolean {
  const rec = loadRequest(id);
  return rec ? saveRequest({ ...rec, ...patch }) : false;
}

/** Writes a record and reads it back byte for byte (an unchanged old value counts as a failure). */
function storeExact(rec: StoredRequest): boolean {
  const json = JSON.stringify(rec);
  let ok: boolean;
  try {
    localStorage.setItem(PREFIX + rec.id, json);
    ok = localStorage.getItem(PREFIX + rec.id) === json;
  } catch {
    ok = false;
  }
  notify();
  return ok;
}

export interface NewRequestKeys {
  privateKey: string;
  pqSeed: string;
  publicKey: string;
}

export type ReplaceKeysResult =
  | { ok: true; rec: StoredRequest }
  /** The browser refused to store the new keys; nothing was sent, the old keys still work. */
  | { ok: false; reason: "store" }
  /**
   * The server refused (or never confirmed) the new public key. `restored`: the old record is back
   * in storage; otherwise `old` is the record matching the server, for the user to export.
   * `confirmed`: the server was asked afterwards and still has the old key (false: unknown).
   */
  | { ok: false; reason: "server"; error: unknown; restored: boolean; confirmed: boolean; old: StoredRequest };

/**
 * Replaces a request's key pair without ever leaving this browser and the server out of step:
 * the new keys are stored (and read back) first, and only then is the new public key sent. If the
 * server doesn't accept it, the old record is put back and the new keys are discarded.
 */
export async function replaceRequestKeys(
  id: string,
  next: NewRequestKeys,
  putPublicKey: (publicKey: string) => Promise<void>,
  /** The public key the server holds now; asked when the PUT fails (a lost answer may hide a success). */
  serverPublicKey?: () => Promise<string>,
): Promise<ReplaceKeysResult> {
  const old = loadRequest(id);
  if (!old) return { ok: false, reason: "store" };
  const updated: StoredRequest = { ...old, privateKey: next.privateKey, pqSeed: next.pqSeed, publicKey: next.publicKey };
  if (!storeExact(updated)) {
    // A refused write leaves the old value; make sure of it before giving up.
    if (loadRequest(id)?.publicKey !== old.publicKey) storeExact(old);
    return { ok: false, reason: "store" };
  }
  try {
    await putPublicKey(next.publicKey);
  } catch (error) {
    let current: string | null = null;
    try {
      current = serverPublicKey ? await serverPublicKey() : null;
    } catch {
      current = null;
    }
    // The PUT went through after all: the new keys (already stored) are the right ones.
    if (current === next.publicKey) return { ok: true, rec: updated };
    return { ok: false, reason: "server", error, restored: storeExact(old), confirmed: current === old.publicKey, old };
  }
  return { ok: true, rec: updated };
}

export function forgetRequest(id: string) {
  try {
    localStorage.removeItem(PREFIX + id);
  } catch {
    /* ignore */
  }
  notify();
}

/** All requests stored in this browser, newest first. */
export function listRequests(): StoredRequest[] {
  const out: StoredRequest[] = [];
  try {
    for (let i = 0; i < localStorage.length; i++) {
      const k = localStorage.key(i);
      if (!k?.startsWith(PREFIX)) continue;
      const rec = loadRequest(k.slice(PREFIX.length));
      if (rec) out.push(rec);
    }
  } catch {
    /* storage disabled */
  }
  return out.sort((a, b) => b.createdAt.localeCompare(a.createdAt));
}

export function exportRequest(rec: StoredRequest): string {
  return JSON.stringify(rec);
}

/** Catalog keys without placeholders. */
type PlainKey = { [K in MsgKey]: [Placeholders<Catalog[K]>] extends [never] ? K : never }[MsgKey];

/** A refused import; the message is a catalog key, translated when shown. */
export class ImportError extends UiError {
  constructor(key: PlainKey) {
    super(key, ...([] as unknown as TArgs<MsgKey>));
    this.name = "ImportError";
  }
}

/** Trims ASCII whitespace only (never NBSP or a BOM, which would hide a tampered paste). */
export function trimAscii(text: string): string {
  return text.replace(/^[\t\n\f\r ]+|[\t\n\f\r ]+$/g, "");
}

/**
 * Parses pasted export JSON. Refuses old (v1, P-256-only) exports, and refuses to replace a stored
 * request whose private keys differ (someone could otherwise swap the key for a request id this
 * browser already tracks). The caller must still check that both private parts match the public
 * key (async; see checkImportedKeys in components/requests.tsx).
 */
export function parseImport(text: string): StoredRequest {
  let value: unknown;
  try {
    // Read exactly as hush-cli reads a key file (no duplicate or case-variant names, §1.2).
    value = parseStrictJSONText(trimAscii(text));
  } catch {
    throw new ImportError("request.importInvalid");
  }
  if (isLegacyRecord(value)) throw new ImportError("request.importLegacy");
  const rec = parseStoredRequest(value);
  if (!rec) throw new ImportError("request.importDamaged");
  const existing = loadRequest(rec.id);
  if (existing && (existing.privateKey !== rec.privateKey || existing.pqSeed !== rec.pqSeed)) {
    throw new ImportError("request.importDifferentKey");
  }
  return rec;
}

/** Length in Unicode code points (what the server's max_note_length counts), not UTF-16 units. */
export function codePoints(text: string): number {
  let n = 0;
  for (const _ of text) n++;
  return n;
}

/** C0/C1 control characters and DEL, except tab and line feed (allowed in notes and labels). */
const CONTROL_RE = /[\u0000-\u0008\u000B-\u001F\u007F-\u009F]/;

export function hasControlChars(text: string): boolean {
  return CONTROL_RE.test(text);
}
