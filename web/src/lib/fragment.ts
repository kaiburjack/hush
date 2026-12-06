import { useCallback, useEffect, useRef, useState } from "react";
import { b64uDecode, type Bytes } from "../crypto/encoding";
import { LINK_KEY_BYTES } from "../crypto/envelope";

const PREFIX = "hush:frag:";

/** The stored copy for `path` ("" when none or storage is off). */
function storedFor(path: string): string {
  try {
    return sessionStorage.getItem(PREFIX + path) ?? "";
  } catch {
    return "";
  }
}

/**
 * Drops the per-tab stored copy for `path` (default: the current page) once it has no more use:
 * a one-time secret handed out or gone, a receipt or request that is done. The page keeps the value
 * it already read; only a reload (or session restore) no longer finds it.
 */
export function forgetFragment(path: string = window.location.pathname): void {
  try {
    sessionStorage.removeItem(PREFIX + path);
  } catch {
    /* storage disabled: nothing stored */
  }
}

/** Drops every stored copy except the one for `keep` (sign-out: nothing of the session stays behind). */
export function forgetFragments(keep?: string): void {
  try {
    const drop: string[] = [];
    for (let i = 0; i < sessionStorage.length; i++) {
      const k = sessionStorage.key(i);
      if (k?.startsWith(PREFIX) && (keep === undefined || k !== PREFIX + keep)) drop.push(k);
    }
    for (const k of drop) sessionStorage.removeItem(k);
  } catch {
    /* storage disabled: nothing stored */
  }
}

/** Removes the fragment from the address bar and the current history entry. */
function stripHash(): void {
  window.history.replaceState(window.history.state, "", window.location.pathname + window.location.search);
}

/** Reads the current URL as useSecretFragment does on mount (strips the fragment, stores a valid one). */
function readFragment(isValid?: (raw: string) => boolean): string {
  const path = window.location.pathname;
  const raw = window.location.hash.replace(/^#/, "");
  const stored = storedFor(path);
  if (!raw) return stored;
  stripHash();
  if (isValid && !isValid(raw)) {
    // Keep a previously stored good value; otherwise surface the bad one so the page can explain.
    return stored && isValid(stored) ? stored : raw;
  }
  try {
    sessionStorage.setItem(PREFIX + path, raw);
  } catch {
    /* storage disabled: reloads will ask for the key again */
  }
  return raw;
}

/**
 * Reads the URL fragment (decryption key, receipt token, request fingerprint and label key) and
 * then removes it from the address bar and the browser history entry, so it does not linger in
 * the history list or in synced tabs.
 *
 * A per-tab copy in sessionStorage (`hush:frag:<path>`) keeps reloads working. That copy is just
 * as sensitive: it lives as long as the tab (and comes back when the browser restores the tab or
 * the session), so pages drop it as soon as it has no more use (forgetFragment: a one-time secret
 * handed out or gone, a receipt or request that is done) and sign-out drops all of them.
 * When `isValid` is given, a fragment that fails it never overwrites a stored valid one (e.g. an
 * in-page "#main" anchor must not replace the key).
 *
 * A fragment that arrives later (the key pasted onto the open page's URL, a hashchange, an
 * in-app navigation to another path or fragment) is consumed the same way and replaces the value,
 * so the page proceeds with it and the key never stays in the address bar. After mount, a
 * fragment that fails `isValid` is left alone (an in-page anchor, not a key).
 */
export function useSecretFragment(isValid?: (raw: string) => boolean): string {
  const [state, setState] = useState(() => ({ path: window.location.pathname, value: readFragment(isValid) }));
  const latest = useRef({ state, isValid });
  latest.current = { state, isValid };
  const sync = useCallback(() => {
    const { state: cur, isValid: valid } = latest.current;
    const path = window.location.pathname;
    const raw = window.location.hash.replace(/^#/, "");
    if (path === cur.path) {
      if (!raw || (valid && !valid(raw))) return;
      const value = readFragment(valid);
      if (value !== cur.value) setState({ path, value });
      return;
    }
    // Another path (same page component, e.g. /s/a → /s/b): its own fragment or stored copy.
    const value = raw && valid && !valid(raw) ? storedFor(path) : readFragment(valid);
    setState({ path, value });
  }, []);
  // After every render: in-app navigations re-render the page without any hash event.
  useEffect(() => sync());
  useEffect(() => {
    window.addEventListener("hashchange", sync);
    window.addEventListener("popstate", sync);
    return () => {
      window.removeEventListener("hashchange", sync);
      window.removeEventListener("popstate", sync);
    };
  }, [sync]);
  return state.value;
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
