/**
 * Strict JSON (docs/DESIGN.md §1.2, "Reading decrypted JSON"). Every JSON document the web app
 * decrypts or imports (secret payloads, file metadata, request label and note tags, request key
 * files) is read exactly as hush-cli reads it (internal/hushcrypto/strictjson.go), so both accept
 * the same inputs:
 *
 * - valid UTF-8 (a fatal TextDecoder that keeps a byte order mark, which JSON.parse then refuses);
 * - exactly one JSON value, nothing after it (JSON.parse);
 * - at most MAX_JSON_DEPTH nested arrays and objects;
 * - no object, at any depth, with two member names equal after foldName: exact duplicates, which
 *   JSON.parse would silently resolve to the last one, and names differing only in case.
 *
 * testdata/strict-json.json holds the cases both implementations are tested against.
 */

/** Nesting limit for decrypted JSON (no client writes any). */
export const MAX_JSON_DEPTH = 64;

export class StrictJSONError extends Error {}

const decoder = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true });

/** A lone UTF-16 surrogate: a string with one has no UTF-8 form (the CLI could never read it). */
const LONE_SURROGATE = /[\uD800-\uDBFF](?![\uDC00-\uDFFF])|(?<![\uD800-\uDBFF])[\uDC00-\uDFFF]/;

/**
 * Case folding for duplicate names, as Go's strings.ToLower on the decoded name: every code point
 * by Unicode's simple lowercase mapping (U+0130 İ → i, where JavaScript's full mapping would give
 * two code points), and a lone surrogate (only possible through a \u escape) as U+FFFD, which is
 * how Go's decoder reads it.
 */
export function foldName(name: string): string {
  let out = "";
  for (const ch of name) {
    const cp = ch.codePointAt(0)!;
    if (cp >= 0xd800 && cp <= 0xdfff) out += "\uFFFD";
    else if (cp === 0x130) out += "i";
    else {
      const lower = ch.toLowerCase();
      out += [...lower].length === 1 ? lower : ch;
    }
  }
  return out;
}

/** Index of the closing quote of the JSON string starting at `start` (text is valid JSON). */
function stringEnd(text: string, start: number): number {
  let i = start + 1;
  while (text[i] !== '"') i += text[i] === "\\" ? 2 : 1;
  return i;
}

/** Checks nesting and member names of text, which JSON.parse has already accepted. */
function checkNames(text: string) {
  const stack: { names: Set<string> | null; wantKey: boolean }[] = [];
  for (let i = 0; i < text.length; i++) {
    const c = text[i];
    const top = stack[stack.length - 1];
    if (c === '"') {
      const end = stringEnd(text, i);
      if (top?.names && top.wantKey) {
        const name = foldName(JSON.parse(text.slice(i, end + 1)) as string);
        if (top.names.has(name)) throw new StrictJSONError("A name appears twice (or in another case)");
        top.names.add(name);
        top.wantKey = false;
      }
      i = end;
    } else if (c === "{" || c === "[") {
      if (stack.length >= MAX_JSON_DEPTH) throw new StrictJSONError("Nested too deeply");
      stack.push({ names: c === "{" ? new Set() : null, wantKey: c === "{" });
    } else if (c === "}" || c === "]") {
      stack.pop();
    } else if (c === "," && top?.names) {
      top.wantKey = true;
    }
  }
}

/** Parses JSON text strictly (see above); throws StrictJSONError or SyntaxError. */
export function parseStrictJSONText(text: string): unknown {
  if (LONE_SURROGATE.test(text)) throw new StrictJSONError("Not valid Unicode text");
  const value: unknown = JSON.parse(text);
  checkNames(text);
  return value;
}

/** Parses UTF-8 JSON bytes strictly (see above); throws on anything else. */
export function parseStrictJSON(bytes: Uint8Array): unknown {
  let text: string;
  try {
    text = decoder.decode(bytes);
  } catch {
    throw new StrictJSONError("Not valid UTF-8");
  }
  return parseStrictJSONText(text);
}
