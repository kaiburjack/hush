import type { AppConfig } from "../api";
import { textEnvelopeBytes } from "../crypto/envelope";

/**
 * Text (envelope) size limits. The server sends the limit that applies to the
 * caller: signed-out creators may get a smaller one than signed-in users.
 */

/** Limit for a new secret created by the current caller. */
export function createLimit(cfg: Pick<AppConfig, "limits">): number {
  return cfg.limits.maxSecretBytes;
}

/**
 * Limit for a reply to a secret request: the responder's own limit, as for a
 * new secret (DESIGN §2.4): the anonymous one when signed out, the full one
 * when signed in. The server sends exactly that as maxSecretBytes.
 */
export function replyLimit(cfg: Pick<AppConfig, "limits">): number {
  return cfg.limits.maxSecretBytes;
}

/**
 * What a reply's MAC adds to its payload: `,"replyMac":"<43 characters>"` (DESIGN §1.4). The reply
 * form keeps room for it, so a text it accepts still fits replyLimit once sealed.
 */
export const REPLY_MAC_OVERHEAD = ',"replyMac":""'.length + 43;

/** The envelope limit the reply form measures text against (replyLimit minus the MAC). */
export function replyFormLimit(limit: number): number {
  return Math.max(0, limit - REPLY_MAC_OVERHEAD);
}

/**
 * The larger limit signing in would unlock, or null when signing in
 * wouldn't help (already signed in, no sign-in, or the same limit).
 */
export function signInLimit(cfg: Pick<AppConfig, "limits" | "auth" | "user">): number | null {
  const full = cfg.limits.maxSecretBytesSignedIn;
  if (cfg.user || !cfg.auth.enabled || full == null || full <= cfg.limits.maxSecretBytes) return null;
  return full;
}

/**
 * Envelope bytes around a text: header, salt, IV, tag and the JSON wrapping including the text's
 * two quotes. A password is assumed (its salt counts), so the form never accepts a text the
 * server would refuse, whichever way the secret is then sealed.
 */
const TEXT_OVERHEAD = textEnvelopeBytes("", true);

/**
 * Bytes a text takes inside the sealed envelope: its UTF-8 JSON-escaped form without the quotes
 * (a quote, backslash or newline counts 2 bytes, other control characters 6). This, not the raw
 * UTF-8 length, is what counts against the server's limit.
 */
export function sealedTextBytes(text: string): number {
  return textEnvelopeBytes(text, true) - TEXT_OVERHEAD;
}

/** The largest sealedTextBytes that fits an envelope limit. */
export function maxTextBytes(maxEnvelopeBytes: number): number {
  return Math.max(0, maxEnvelopeBytes - TEXT_OVERHEAD);
}
