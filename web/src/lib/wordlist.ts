/**
 * Loads the EFF large wordlist (7,776 words) for passphrases, only when one is generated: it is
 * a separate file (assets/wordlist-<hash>.txt, about 25 KB compressed), not part of the bundle.
 *
 * It is data, not code: fetch() with the SHA-384 the build computed as `integrity` (the bundle
 * that holds the value is itself loaded with SRI), so a file with other bytes is refused. Every
 * supported browser verifies integrity on fetch(); none of this depends on modulepreload or on
 * import() (which carries no integrity, so Integrity-Policy would refuse it). The URL is resolved
 * against the bundle's own URL, so with http.assets_url it comes from the asset origin like the
 * bundle (a CORS request: connect-src and Access-Control-Allow-Origin), and on a static host from
 * there.
 *
 * A load that hangs is given up after LOAD_TIMEOUT_MS; a failed load is not remembered, so the
 * next Generate tries again.
 */
import { wordlist } from "virtual:hush-wordlist";
import { WORD_COUNT } from "./passgen";

/** How long a load may take before it counts as failed (the file is about 25 KB on the wire). */
export const LOAD_TIMEOUT_MS = 20_000;

let loading: Promise<readonly string[]> | null = null;

/** The words, in list order (cached once loaded; a failed or timed-out load can be retried). */
export function loadWordlist(): Promise<readonly string[]> {
  if (!loading) {
    const p = load();
    loading = p;
    p.catch(() => {
      if (loading === p) loading = null;
    });
  }
  return loading;
}

async function load(): Promise<readonly string[]> {
  const ctrl = new AbortController();
  const timer = setTimeout(() => ctrl.abort(new Error("wordlist: timed out")), LOAD_TIMEOUT_MS);
  try {
    const text =
      "load" in wordlist ? await untilAborted(wordlist.load(), ctrl.signal) : await fetchText(wordlist.file, wordlist.integrity, ctrl.signal);
    return parseServedWordlist(text);
  } finally {
    clearTimeout(timer);
  }
}

async function fetchText(file: string, integrity: string, signal: AbortSignal): Promise<string> {
  const res = await fetch(new URL(file, import.meta.url), {
    integrity,
    credentials: "omit",
    signal,
  });
  if (!res.ok) throw new Error(`wordlist: HTTP ${res.status}`);
  return await res.text();
}

/** p, or the signal's reason once it aborts (the dev and test loader has no signal of its own). */
function untilAborted<T>(p: Promise<T>, signal: AbortSignal): Promise<T> {
  return new Promise((resolve, reject) => {
    signal.addEventListener("abort", () => reject(signal.reason as Error), { once: true });
    p.then(resolve, reject);
  });
}

/**
 * The served file: "#" lines (the attribution), then exactly 7,776 unique words of a–z and "-",
 * one per line, with a final newline.
 */
export function parseServedWordlist(text: string): readonly string[] {
  const lines = text.split("\n");
  if (lines.pop() !== "") throw new Error("wordlist: no final newline");
  let start = 0;
  while (start < lines.length && lines[start]!.startsWith("#")) start++;
  const words = lines.slice(start);
  if (words.length !== WORD_COUNT || new Set(words).size !== WORD_COUNT || !words.every((w) => /^[a-z-]+$/.test(w))) {
    throw new Error("wordlist: incomplete");
  }
  return Object.freeze(words);
}
