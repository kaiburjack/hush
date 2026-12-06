/** Byte arrays backed by a plain ArrayBuffer (what WebCrypto's BufferSource accepts). */
export type Bytes = Uint8Array<ArrayBuffer>;

const textEncoder = new TextEncoder();
const textDecoder = new TextDecoder("utf-8", { fatal: true });

export function utf8(s: string): Bytes {
  return textEncoder.encode(s);
}

export function fromUtf8(b: Uint8Array): string {
  return textDecoder.decode(b);
}

export function randomBytes(n: number): Bytes {
  const out = new Uint8Array(n);
  crypto.getRandomValues(out);
  return out;
}

export function concatBytes(...parts: Uint8Array[]): Bytes {
  const total = parts.reduce((n, p) => n + p.length, 0);
  const out = new Uint8Array(total);
  let off = 0;
  for (const p of parts) {
    out.set(p, off);
    off += p.length;
  }
  return out;
}

/** base64url without padding. */
export function b64uEncode(bytes: Uint8Array): string {
  let bin = "";
  const step = 0x8000;
  for (let i = 0; i < bytes.length; i += step) {
    bin += String.fromCharCode(...bytes.subarray(i, i + step));
  }
  return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

const B64U_RE = /^[A-Za-z0-9_-]*$/;

/**
 * Decodes base64url, strictly (one rule everywhere, matching the Go side's DecodeB64Strict):
 * alphabet [A-Za-z0-9_-] only, no padding, no whitespace, and canonical (unused trailing bits
 * must be zero, so every byte string has exactly one encoding). Throws on anything else.
 */
export function b64uDecode(s: string): Bytes {
  if (typeof s !== "string" || !B64U_RE.test(s) || s.length % 4 === 1) {
    throw new Error("Invalid base64url string");
  }
  const b64 = s.replace(/-/g, "+").replace(/_/g, "/");
  const padded = b64 + "=".repeat((4 - (b64.length % 4)) % 4);
  const bin = atob(padded);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  if (b64uEncode(out) !== s) throw new Error("Non-canonical base64url string");
  return out;
}

/** Constant-shape check that a string decodes to exactly n bytes. */
export function isB64uOfLength(s: string, n: number): boolean {
  try {
    return b64uDecode(s).length === n;
  } catch {
    return false;
  }
}
