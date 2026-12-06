import { useState } from "react";
import { b64uDecode, type Bytes } from "../crypto/encoding";
import { LINK_KEY_BYTES } from "../crypto/envelope";

const PREFIX = "hush:frag:";

/**
 * Reads the URL fragment (decryption key, receipt token, request fingerprint) once and then
 * removes it from the address bar and the browser history entry, so the key does not linger in
 * history, session restore or synced tabs.
 *
 * A per-tab sessionStorage copy keeps reloads working; it is discarded when the tab is closed.
 * When `isValid` is given, a fragment that fails it never overwrites a stored valid one (e.g. an
 * in-page "#main" anchor must not replace the key).
 */
export function useSecretFragment(isValid?: (raw: string) => boolean): string {
  const [value] = useState(() => {
    const storageKey = PREFIX + window.location.pathname;
    const raw = window.location.hash.replace(/^#/, "");
    let stored = "";
    try {
      stored = sessionStorage.getItem(storageKey) ?? "";
    } catch {
      /* storage disabled */
    }
    if (!raw) return stored;
    window.history.replaceState(window.history.state, "", window.location.pathname + window.location.search);
    if (isValid && !isValid(raw)) {
      // Keep a previously stored good value; otherwise surface the bad one so the page can explain.
      return stored && isValid(stored) ? stored : raw;
    }
    try {
      sessionStorage.setItem(storageKey, raw);
    } catch {
      /* storage disabled: reloads will ask for the key again */
    }
    return raw;
  });
  return value;
}

/** Strips ASCII whitespace (tab, LF, FF, CR, space) from both ends; never NBSP, BOM or other Unicode spaces. */
export function trimAsciiWhitespace(s: string): string {
  return s.replace(/^[\t\n\f\r ]+|[\t\n\f\r ]+$/g, "");
}

/**
 * A decryption key pasted by the recipient: the bare base64url key or a whole link with the key
 * after '#'. Only the whole paste is trimmed (ASCII whitespace only); the key itself must be
 * strict, canonical base64url of exactly LINK_KEY_BYTES bytes. Null otherwise.
 */
export function keyFromPaste(input: string): Bytes | null {
  const whole = trimAsciiWhitespace(input);
  const raw = whole.includes("#") ? whole.slice(whole.indexOf("#") + 1) : whole;
  try {
    const k = b64uDecode(raw);
    return k.length === LINK_KEY_BYTES ? k : null;
  } catch {
    return null;
  }
}

/** The key in a link fragment (no trimming at all: fragments are machine-made). */
export function keyFromFragment(fragment: string): Bytes | null {
  const raw = fragment.replace(/^#/, "");
  if (!raw) return null;
  try {
    const k = b64uDecode(raw);
    return k.length === LINK_KEY_BYTES ? k : null;
  } catch {
    return null;
  }
}
