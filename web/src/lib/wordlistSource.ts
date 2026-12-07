/**
 * The EFF large wordlist at build time (Node only: web/vite.config.ts turns it into the lazily
 * fetched asset, the tests read it directly). The file is internal/passgen/eff_large_wordlist.txt,
 * the one copy that hush-cli embeds too; both sides pin its SHA-256, so the web app and the CLI
 * can never draw words from different lists.
 *
 * Source: Electronic Frontier Foundation, https://www.eff.org/files/2016/07/18/eff_large_wordlist.txt,
 * licensed CC BY 3.0 US (README "License"), unchanged.
 */
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { resolve } from "node:path";

export const WORDLIST_PATH = resolve(import.meta.dirname, "../../../internal/passgen/eff_large_wordlist.txt");
/** SHA-256 of the file (EFF's original); internal/passgen pins the same value. */
export const EFF_WORDLIST_SHA256 = "addd35536511597a02fa0a9ff1e5284677b8883b83e986e43f15a3db996b903e";
export const WORD_COUNT = 7776;

/** The i-th five-dice roll in order: 0 → "11111", 7775 → "66666". */
export function diceIndex(i: number): string {
  let s = "";
  for (let k = 0; k < 5; k++) {
    s = String.fromCharCode(49 + (i % 6)) + s;
    i = Math.floor(i / 6);
  }
  return s;
}

/**
 * The words of the EFF file, checked like internal/passgen: the pinned SHA-256, then the format
 * (7,776 lines "<dice index>\t<word>", indices 11111–66666 complete and in order, unique words of
 * a–z and "-").
 */
export function parseWordlist(bytes: Uint8Array, expectedSha256 = EFF_WORDLIST_SHA256): string[] {
  const sum = createHash("sha256").update(bytes).digest("hex");
  if (sum !== expectedSha256) throw new Error(`wordlist: SHA-256 ${sum}, expected ${expectedSha256}`);
  const text = new TextDecoder("utf-8", { fatal: true }).decode(bytes);
  if (!text.endsWith("\n")) throw new Error("wordlist: no final newline");
  const lines = text.slice(0, -1).split("\n");
  if (lines.length !== WORD_COUNT) throw new Error(`wordlist: ${lines.length} lines, expected ${WORD_COUNT}`);
  const seen = new Set<string>();
  return lines.map((line, i) => {
    const m = /^([1-6]{5})\t([a-z-]+)$/.exec(line);
    if (!m || m[1] !== diceIndex(i) || seen.has(m[2]!)) throw new Error(`wordlist: line ${i + 1} is malformed`);
    seen.add(m[2]!);
    return m[2]!;
  });
}

export function readWordlist(path = WORDLIST_PATH): string[] {
  return parseWordlist(readFileSync(path));
}

/**
 * The attribution the licence asks for (CC BY 3.0 US: author, title, source URI, licence and
 * a note of the changes), at the top of the served word list, so it travels inside the hashed,
 * integrity-checked file wherever that is hosted. Lines start with "#", which no word does; the
 * app skips them (src/lib/wordlist.ts).
 */
export const SERVED_HEADER =
  [
    "# EFF Large Wordlist for Passphrases, by the Electronic Frontier Foundation (EFF), July 2016",
    "# Source: https://www.eff.org/files/2016/07/18/eff_large_wordlist.txt",
    "# License: Creative Commons Attribution 3.0 United States (CC BY 3.0 US)",
    "#          https://creativecommons.org/licenses/by/3.0/us/",
    "# Changed: the dice numbers are left out (one word per line, in the original order),",
    "#          and this header is added.",
  ].join("\n") + "\n";

/** The served word list, assets/wordlist-<hash>.txt: the attribution, then the 7,776 words, one per line. */
export function servedWordlist(words: readonly string[] = readWordlist()): string {
  return SERVED_HEADER + words.join("\n") + "\n";
}
