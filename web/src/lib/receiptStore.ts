/**
 * Tracking (read receipt) tokens for secrets created in this browser (docs/DESIGN.md §4.8).
 *
 * localStorage["hush:receipt:{id}"], `id` being this browser's random handle for the entry: the
 * secret's ID is not kept (the token is all the receipts page needs), so storage holds nothing
 * that fetches, or burns, a secret. Same client-side trust boundary as request keys. A token only
 * lets its holder see the status of, or delete, that one secret.
 */
import { b64uEncode } from "../crypto/encoding";

const PREFIX = "hush:receipt:";
export const RECEIPTS_CHANGED = "hush:receipts-changed";

const DAY_MS = 86_400_000;
/**
 * The server keeps a receipt until its secret's expiry plus `receipts.retention` (DESIGN §2.3,
 * default 7 days) and answers 404 afterwards. Past that point the receipts page shows the entry
 * as finished ("Removed") without asking the server. A server configured with a longer retention
 * would still know it, but only to report a final status (expired, burned or revoked).
 */
export const RECEIPT_RETENTION_MS = 7 * DAY_MS;
/** Stored tracking links are forgotten for good this long after their secret expired. */
export const RECEIPT_PRUNE_AFTER_MS = 30 * DAY_MS;

/** True when the server no longer has a record for this receipt (no need to ask it). */
export function receiptLapsed(rec: Pick<StoredReceipt, "expiresAt">, now = Date.now()): boolean {
  return Date.parse(rec.expiresAt) + RECEIPT_RETENTION_MS < now;
}

export interface StoredReceipt {
  v: 2;
  /** This browser's handle for the entry (random; not the secret's ID). */
  id: string;
  token: string;
  createdAt: string;
  expiresAt: string;
  oneTime: boolean;
  hasFile: boolean;
}

const ID_RE = /^[A-Za-z0-9_-]{8,64}$/;
const validDate = (v: unknown): v is string => typeof v === "string" && !Number.isNaN(Date.parse(v));

/** A receipt to store: everything but its handle, which saveReceipt picks. */
export type NewReceipt = Omit<StoredReceipt, "v" | "id">;

/** A stored receipt (v2), or null. */
export function parseStoredReceipt(value: unknown): StoredReceipt | null {
  if (typeof value !== "object" || value === null) return null;
  const o = value as Record<string, unknown>;
  if (o.v !== 2 || typeof o.id !== "string" || !ID_RE.test(o.id)) return null;
  const fields = parseFields(o);
  return fields && { v: 2, id: o.id, ...fields };
}

/** A receipt stored by an earlier version (v1, keyed by its secret's ID): its fields and that key. */
function parseLegacyReceipt(value: unknown): { key: string; fields: NewReceipt } | null {
  if (typeof value !== "object" || value === null) return null;
  const o = value as Record<string, unknown>;
  if (o.v !== 1 || typeof o.secretId !== "string" || !ID_RE.test(o.secretId)) return null;
  const fields = parseFields(o);
  return fields && { key: PREFIX + o.secretId, fields };
}

function parseFields(o: Record<string, unknown>): NewReceipt | null {
  if (
    typeof o.token !== "string" ||
    o.token.length < 16 ||
    o.token.length > 256 ||
    !validDate(o.createdAt) ||
    !validDate(o.expiresAt) ||
    typeof o.oneTime !== "boolean" ||
    typeof o.hasFile !== "boolean"
  ) {
    return null;
  }
  return { token: o.token, createdAt: o.createdAt, expiresAt: o.expiresAt, oneTime: o.oneTime, hasFile: o.hasFile };
}

/** A new random handle (128 bits, base64url). */
function newId(): string {
  return b64uEncode(crypto.getRandomValues(new Uint8Array(16)));
}

function notify() {
  try {
    window.dispatchEvent(new Event(RECEIPTS_CHANGED));
  } catch {
    /* not in a browser */
  }
}

/** Saves a receipt under a new handle; returns false when storage is unavailable or full. */
export function saveReceipt(fields: NewReceipt): boolean {
  const rec: StoredReceipt = { v: 2, id: newId(), ...fields };
  try {
    localStorage.setItem(PREFIX + rec.id, JSON.stringify(rec));
  } catch {
    return false;
  }
  notify();
  return true;
}

/** Forgets the receipt with this handle (StoredReceipt.id). */
export function forgetReceipt(id: string) {
  try {
    localStorage.removeItem(PREFIX + id);
  } catch {
    /* ignore */
  }
  notify();
}

/**
 * Removes tracking links whose secret expired more than RECEIPT_PRUNE_AFTER_MS ago, so the list
 * (and the work done for it) doesn't grow forever. Returns how many were removed.
 */
export function pruneReceipts(now = Date.now()): number {
  const old = listReceipts().filter((r) => Date.parse(r.expiresAt) + RECEIPT_PRUNE_AFTER_MS < now);
  if (old.length === 0) return 0;
  for (const r of old) {
    try {
      localStorage.removeItem(PREFIX + r.id);
    } catch {
      /* ignore */
    }
  }
  notify();
  return old.length;
}

/**
 * All receipts stored in this browser, newest first. Corrupt entries are skipped; entries of an
 * earlier version are stored again under a new handle, without their secret's ID.
 */
export function listReceipts(): StoredReceipt[] {
  const out: StoredReceipt[] = [];
  try {
    const keys = Array.from({ length: localStorage.length }, (_, i) => localStorage.key(i));
    for (const k of keys) {
      if (!k?.startsWith(PREFIX)) continue;
      try {
        const value: unknown = JSON.parse(localStorage.getItem(k) ?? "");
        const rec = parseStoredReceipt(value);
        if (rec) {
          if (PREFIX + rec.id === k) out.push(rec);
          continue;
        }
        const legacy = parseLegacyReceipt(value);
        if (legacy?.key !== k) continue;
        const moved: StoredReceipt = { v: 2, id: newId(), ...legacy.fields };
        localStorage.setItem(PREFIX + moved.id, JSON.stringify(moved));
        localStorage.removeItem(k);
        out.push(moved);
      } catch {
        /* skip */
      }
    }
  } catch {
    /* storage disabled */
  }
  return out.sort((a, b) => b.createdAt.localeCompare(a.createdAt));
}
