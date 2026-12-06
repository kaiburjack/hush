/**
 * Tracking (read receipt) tokens for secrets created in this browser (docs/DESIGN.md §4.8).
 *
 * localStorage["hush:receipt:{secretId}"]: same client-side trust boundary as request keys.
 * A token only lets its holder see the status of, or delete, that one secret.
 */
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
  v: 1;
  secretId: string;
  token: string;
  createdAt: string;
  expiresAt: string;
  oneTime: boolean;
  hasFile: boolean;
}

const ID_RE = /^[A-Za-z0-9_-]{8,64}$/;
const validDate = (v: unknown): v is string => typeof v === "string" && !Number.isNaN(Date.parse(v));

export function parseStoredReceipt(value: unknown): StoredReceipt | null {
  if (typeof value !== "object" || value === null) return null;
  const o = value as Record<string, unknown>;
  if (
    o.v !== 1 ||
    typeof o.secretId !== "string" ||
    !ID_RE.test(o.secretId) ||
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
  return {
    v: 1,
    secretId: o.secretId,
    token: o.token,
    createdAt: o.createdAt,
    expiresAt: o.expiresAt,
    oneTime: o.oneTime,
    hasFile: o.hasFile,
  };
}

function notify() {
  try {
    window.dispatchEvent(new Event(RECEIPTS_CHANGED));
  } catch {
    /* not in a browser */
  }
}

/** Saves a receipt; returns false when storage is unavailable or full. */
export function saveReceipt(rec: StoredReceipt): boolean {
  try {
    localStorage.setItem(PREFIX + rec.secretId, JSON.stringify(rec));
  } catch {
    return false;
  }
  notify();
  return true;
}

export function forgetReceipt(secretId: string) {
  try {
    localStorage.removeItem(PREFIX + secretId);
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
      localStorage.removeItem(PREFIX + r.secretId);
    } catch {
      /* ignore */
    }
  }
  notify();
  return old.length;
}

/** All receipts stored in this browser, newest first. Corrupt entries are skipped. */
export function listReceipts(): StoredReceipt[] {
  const out: StoredReceipt[] = [];
  try {
    for (let i = 0; i < localStorage.length; i++) {
      const k = localStorage.key(i);
      if (!k?.startsWith(PREFIX)) continue;
      try {
        const rec = parseStoredReceipt(JSON.parse(localStorage.getItem(k) ?? ""));
        if (rec && PREFIX + rec.secretId === k) out.push(rec);
      } catch {
        /* skip */
      }
    }
  } catch {
    /* storage disabled */
  }
  return out.sort((a, b) => b.createdAt.localeCompare(a.createdAt));
}
