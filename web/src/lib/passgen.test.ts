/**
 * The generator against testdata/passgen-vectors.json, which internal/passgen (hush-cli) checks
 * too: the same alphabets, entropy, refusals and draws. Plus the wordlist pin, the absence of
 * modulo bias, and the class and word guarantees.
 */
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { describe, expect, it } from "vitest";
import {
  DEFAULT_OPTIONS,
  DIGITS,
  GenError,
  LOOKALIKES,
  LOWER,
  MAX_LENGTH,
  MAX_WORDS,
  MIN_LENGTH,
  MIN_WORDS,
  SEPARATORS,
  SYMBOLS,
  UPPER,
  alphabet,
  cryptoSource,
  displayBits,
  entropyBits,
  generate,
  uniform,
  validate,
  type GenOptions,
  type RandomSource,
} from "./passgen";
import { EFF_WORDLIST_SHA256, WORDLIST_PATH, diceIndex, parseWordlist, readWordlist } from "./wordlistSource";

const root = resolve(import.meta.dirname, "../../..");

interface Fixture {
  wordlist: { path: string; fileSha256: string; wordsSha256: string; count: number; first: string; last: string };
  classes: { upper: string; lower: string; digits: string; symbols: string; lookalikes: string };
  defaults: GenOptions;
  limits: { minLength: number; maxLength: number; minWords: number; maxWords: number; separators: string[] };
  options: { name: string; options: GenOptions; alphabet: string; entropyBits: number; displayBits: number }[];
  invalid: { name: string; options: GenOptions; error: string }[];
  sequences: { name: string; options: GenOptions; random: number[]; password: string }[];
}

const fixture = JSON.parse(readFileSync(resolve(root, "testdata/passgen-vectors.json"), "utf8")) as Fixture;
const words = readWordlist();

/** A source that hands out `values` in order and fails when asked for more. */
function fixed(values: number[]): RandomSource & { left: () => number } {
  let i = 0;
  const next = () => {
    if (i >= values.length) throw new Error("the generator drew more values than the fixture has");
    return values[i++]!;
  };
  return Object.assign(next, { left: () => values.length - i });
}

describe("testdata/passgen-vectors.json (shared with Go)", () => {
  it("the classes, defaults and limits", () => {
    expect(fixture.classes).toEqual({ upper: UPPER, lower: LOWER, digits: DIGITS, symbols: SYMBOLS, lookalikes: LOOKALIKES });
    expect(fixture.defaults).toEqual(DEFAULT_OPTIONS);
    expect(fixture.limits).toEqual({ minLength: MIN_LENGTH, maxLength: MAX_LENGTH, minWords: MIN_WORDS, maxWords: MAX_WORDS, separators: [...SEPARATORS] });
  });

  it.each(fixture.options.map((c) => [c.name, c] as const))("%s: alphabet and entropy", (_, c) => {
    expect(alphabet(c.options)).toBe(c.alphabet);
    expect(Math.abs(entropyBits(c.options) - c.entropyBits)).toBeLessThan(1e-9);
    expect(displayBits(entropyBits(c.options))).toBe(c.displayBits);
  });

  it.each(fixture.invalid.map((c) => [c.name, c] as const))("refuses: %s", (_, c) => {
    expect(validate(c.options)).toBe(c.error);
    expect(() => alphabet(c.options)).toThrow(GenError);
    expect(() => entropyBits(c.options)).toThrow(GenError);
    expect(() => generate(c.options, words)).toThrow(GenError);
  });

  it.each(fixture.sequences.map((c) => [c.name, c] as const))("draws: %s", (_, c) => {
    const src = fixed(c.random);
    expect(generate(c.options, words, src)).toBe(c.password);
    expect(src.left(), "values left over: the draws differ from Go's").toBe(0);
  });
});

describe("the EFF wordlist", () => {
  it("is the pinned file, with the words Go uses", () => {
    expect(WORDLIST_PATH).toBe(resolve(root, fixture.wordlist.path));
    const bytes = readFileSync(WORDLIST_PATH);
    expect(createHash("sha256").update(bytes).digest("hex")).toBe(EFF_WORDLIST_SHA256);
    expect(EFF_WORDLIST_SHA256).toBe(fixture.wordlist.fileSha256);
    expect(words).toHaveLength(fixture.wordlist.count);
    expect([words[0], words.at(-1)]).toEqual([fixture.wordlist.first, fixture.wordlist.last]);
    expect(createHash("sha256").update(words.join("\n")).digest("hex")).toBe(fixture.wordlist.wordsSha256);
    expect([diceIndex(0), diceIndex(1), diceIndex(6), diceIndex(7775)]).toEqual(["11111", "11112", "11121", "66666"]);
  });

  it("refuses another list or a malformed one", () => {
    const text = readFileSync(WORDLIST_PATH, "utf8");
    expect(() => parseWordlist(Buffer.from(text + "66667\textra\n"))).toThrow(/SHA-256/);
    const lines = text.slice(0, -1).split("\n");
    const edited = (i: number, line: string) => {
      const c = [...lines];
      c[i] = line;
      return c.join("\n") + "\n";
    };
    for (const bad of [
      text.slice(0, -1),
      lines.slice(1).join("\n") + "\n",
      edited(1, "11113\tabdomen"),
      edited(1, "11112\tabacus"),
      edited(1, "11112\tAbdomen"),
      edited(1, "11112 abdomen"),
      edited(1, "11112\tabd0men"),
    ]) {
      const b = Buffer.from(bad);
      // With its own hash expected, only the format check can refuse it.
      expect(() => parseWordlist(b, createHash("sha256").update(b).digest("hex"))).toThrow(/wordlist/);
    }
  });
});

/** SHA-256 in counter mode, mapped into [lo, 2^32): a fixed sample, so the test is deterministic. */
function counterSource(name: string, lo: number): RandomSource {
  let n = 0;
  return () => {
    const h = createHash("sha256").update(`${name}/${n++}`).digest();
    const v = h.readBigUInt64BE(0) % BigInt(2 ** 32 - lo);
    return lo + Number(v);
  };
}

describe("uniform draws", () => {
  it("have no modulo bias: values at and above the last multiple of n are drawn again", () => {
    const n = 90;
    const limit = 2 ** 32 - (2 ** 32 % n);
    expect(limit).toBe(4294967220);
    // Concentrated just below 2^32: a plain modulo would double residues 0–75 here.
    const next = counterSource("bias", limit - n);
    const counts = new Array<number>(n).fill(0);
    const draws = 90_000;
    for (let i = 0; i < draws; i++) counts[uniform(n, next)]!++;
    const expected = draws / n;
    const chi2 = counts.reduce((s, c) => s + (c - expected) ** 2 / expected, 0);
    expect(chi2, `chi-square over ${n} residues`).toBeLessThan(155); // 89 degrees of freedom, p ≈ 1e-5

    const src = fixed([limit, 2 ** 32 - 1, limit - 1]);
    expect(uniform(n, src)).toBe(n - 1);
    expect(src.left()).toBe(0);
    expect(() => uniform(0, src)).toThrow(RangeError);
  });

  it("come from crypto.getRandomValues", () => {
    const next = cryptoSource();
    const seen = new Set<number>();
    for (let i = 0; i < 200; i++) seen.add(next());
    expect(seen.size).toBeGreaterThan(190);
  });
});

describe("generated values", () => {
  it("contain every enabled class and nothing else", () => {
    for (const o of [
      { ...DEFAULT_OPTIONS, length: 8, avoidLookalikes: true },
      { ...DEFAULT_OPTIONS, length: 8, lower: false, symbols: false },
      { ...DEFAULT_OPTIONS },
      { ...DEFAULT_OPTIONS, length: 128, upper: false, digits: false, avoidLookalikes: true },
    ]) {
      const a = alphabet(o);
      const sets = ([["upper", UPPER], ["lower", LOWER], ["digits", DIGITS], ["symbols", SYMBOLS]] as const)
        .filter(([c]) => o[c])
        .map(([, s]) => [...s].filter((ch) => !o.avoidLookalikes || !LOOKALIKES.includes(ch)));
      for (let i = 0; i < 300; i++) {
        const s = generate(o, null);
        expect(s).toHaveLength(o.length);
        expect([...s].every((ch) => a.includes(ch))).toBe(true);
        for (const set of sets) expect(set.some((ch) => s.includes(ch)), `${s} lacks one of ${set.join("")}`).toBe(true);
      }
    }
  });

  it("passphrases are words of the list", () => {
    const known = new Set(words);
    for (const o of [
      { ...DEFAULT_OPTIONS, kind: "passphrase" as const, separator: " " },
      { ...DEFAULT_OPTIONS, kind: "passphrase" as const, words: 3, separator: ".", capitalize: true },
      { ...DEFAULT_OPTIONS, kind: "passphrase" as const, words: 20, separator: "_", addDigit: true },
    ]) {
      for (let i = 0; i < 200; i++) {
        const parts = generate(o, words).split(o.separator);
        expect(parts).toHaveLength(o.words);
        let digits = 0;
        for (let p of parts) {
          const stripped = p.replace(/[0-9]+$/, "");
          digits += p.length - stripped.length;
          p = stripped;
          if (o.capitalize) {
            expect(p[0]).toBe(p[0]!.toUpperCase());
            p = p[0]!.toLowerCase() + p.slice(1);
          }
          expect(known.has(p), p).toBe(true);
        }
        expect(digits).toBe(o.addDigit ? 1 : 0);
      }
    }
  });

  it("needs the complete list for passphrases, and stops an endless series of redraws", () => {
    const o = { ...DEFAULT_OPTIONS, kind: "passphrase" as const };
    expect(() => generate(o, null)).toThrow(/not loaded/);
    expect(() => generate(o, words.slice(1))).toThrow(/incomplete/);
    // Always index 0 ("A"): never a lower-case letter.
    expect(() => generate({ ...DEFAULT_OPTIONS, length: 8, digits: false, symbols: false }, null, () => 0)).toThrow(/attempts/);
  });
});
