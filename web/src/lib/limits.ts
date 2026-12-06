import type { AppConfig } from "../api";

/**
 * Text (envelope) size limits. The server sends the limit that applies to the
 * caller: signed-out creators may get a smaller one than signed-in users.
 */

/** Limit for a new secret created by the current caller. */
export function createLimit(cfg: Pick<AppConfig, "limits">): number {
  return cfg.limits.maxSecretBytes;
}

/**
 * Limit for a reply to a secret request: always the signed-in limit (the
 * requester invited the responder). Older servers don't send it: their
 * maxSecretBytes applies to everyone.
 */
export function replyLimit(cfg: Pick<AppConfig, "limits">): number {
  return cfg.limits.maxSecretBytesSignedIn ?? cfg.limits.maxSecretBytes;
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
