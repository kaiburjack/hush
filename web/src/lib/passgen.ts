/**
 * Password and passphrase generator (DESIGN §4.13). Exactly the semantics of hush-cli's
 * internal/passgen: the same alphabets, the same unbiased draws (one uniform 32-bit value per
 * draw, rejection instead of modulo bias), the same entropy figure. testdata/passgen-vectors.json
 * pins both to the same alphabets, entropy and outputs for fixed random sequences.
 *
 * Randomness comes only from crypto.getRandomValues. Generated values are never stored; only the
 * options are remembered (localStorage, see generatorSettings).
 */

export const UPPER = "ABCDEFGHIJKLMNOPQRSTUVWXYZ";
export const LOWER = "abcdefghijklmnopqrstuvwxyz";
export const DIGITS = "0123456789";
/** ASCII punctuation without space, quotes (' " `) and backslash: no escaping in single quotes (shell, YAML) or double quotes (JSON, YAML, .env). */
export const SYMBOLS = "!#$%&()*+,-./:;<=>?@[]^_{|}~";
/** Left out with "avoid look-alikes": characters easily mistaken for one another. */
export const LOOKALIKES = "Il1|O0o";

export const MIN_LENGTH = 8;
export const MAX_LENGTH = 128;
export const MIN_WORDS = 3;
export const MAX_WORDS = 20;
export const WORD_COUNT = 7776;
/** Hyphen, space, period, underscore, none. */
export const SEPARATORS = ["-", " ", ".", "_", ""] as const;
export type Separator = (typeof SEPARATORS)[number];
/** Redraws of a candidate that lacks a class (the worst valid case, 8 characters with all classes and no look-alikes, succeeds in 43.7% of draws). */
const MAX_ATTEMPTS = 10_000;

export type Kind = "chars" | "passphrase";
export type CharClass = "upper" | "lower" | "digits" | "symbols";
export const CLASSES: readonly CharClass[] = ["upper", "lower", "digits", "symbols"];
const CLASS_CHARS: Record<CharClass, string> = { upper: UPPER, lower: LOWER, digits: DIGITS, symbols: SYMBOLS };

/** The generator's options (the fixture's JSON; the same fields as Go's passgen.Options). */
export interface GenOptions {
  kind: Kind;
  length: number;
  upper: boolean;
  lower: boolean;
  digits: boolean;
  symbols: boolean;
  avoidLookalikes: boolean;
  words: number;
  separator: string;
  capitalize: boolean;
  addDigit: boolean;
}

/** 20 characters from all four classes, look-alikes allowed; passphrases of 6 words joined by "-". */
export const DEFAULT_OPTIONS: GenOptions = {
  kind: "chars",
  length: 20,
  upper: true,
  lower: true,
  digits: true,
  symbols: true,
  avoidLookalikes: false,
  words: 6,
  separator: "-",
  capitalize: false,
  addDigit: false,
};

/** Why options are refused (the same codes as Go). */
export type GenErrorCode = "no_classes" | "too_short" | "length" | "words" | "separator" | "kind";

export class GenError extends Error {
  constructor(readonly code: GenErrorCode) {
    super(`passgen: ${code}`);
  }
}

/** The enabled classes' characters, in alphabet order, look-alikes removed when asked. */
function classSets(o: GenOptions): string[] {
  return CLASSES.filter((c) => o[c]).map((c) =>
    o.avoidLookalikes ? [...CLASS_CHARS[c]].filter((ch) => !LOOKALIKES.includes(ch)).join("") : CLASS_CHARS[c],
  );
}

/** The reason the options are impossible or out of range, or null. */
export function validate(o: GenOptions): GenErrorCode | null {
  if (o.kind === "chars") {
    const n = classSets(o).length;
    if (n === 0) return "no_classes";
    if (o.length < n) return "too_short";
    if (!Number.isInteger(o.length) || o.length < MIN_LENGTH || o.length > MAX_LENGTH) return "length";
    return null;
  }
  if (o.kind === "passphrase") {
    if (!Number.isInteger(o.words) || o.words < MIN_WORDS || o.words > MAX_WORDS) return "words";
    if (!(SEPARATORS as readonly string[]).includes(o.separator)) return "separator";
    return null;
  }
  return "kind";
}

function check(o: GenOptions) {
  const code = validate(o);
  if (code) throw new GenError(code);
}

/** The characters a password is drawn from, in class order ("" for passphrases). */
export function alphabet(o: GenOptions): string {
  check(o);
  return o.kind === "chars" ? classSets(o).join("") : "";
}

/**
 * Strength in bits: log2 of the number of equally likely outcomes.
 *
 * Characters (alphabet size N, length L, enabled classes of sizes n_i): by inclusion–exclusion,
 * Σ_S (−1)^|S| (N − n_S)^L strings contain every class, so
 *   bits = L·log2(N) + log2(Σ_S (−1)^|S| ((N − n_S)/N)^L)
 * summed over the subsets S in bitmask order (as Go does). Passphrases: words·log2(7776), plus
 * log2(10) + log2(words) for the added digit (its value and the word it follows).
 */
export function entropyBits(o: GenOptions): number {
  check(o);
  if (o.kind === "passphrase") {
    let bits = o.words * Math.log2(WORD_COUNT);
    if (o.addDigit) bits += Math.log2(10) + Math.log2(o.words);
    return bits;
  }
  const sets = classSets(o);
  const n = sets.reduce((s, c) => s + c.length, 0);
  let sum = 0;
  for (let mask = 0; mask < 1 << sets.length; mask++) {
    let missing = 0;
    let sign = 1;
    sets.forEach((c, i) => {
      if (mask & (1 << i)) {
        missing += c.length;
        sign = -sign;
      }
    });
    sum += sign * Math.pow((n - missing) / n, o.length);
  }
  return o.length * Math.log2(n) + Math.log2(sum);
}

/** As shown ("≈ 129 bits"): rounded down, so it never overstates. */
export const displayBits = (bits: number) => Math.floor(bits);

/** A source of uniform 32-bit values. */
export type RandomSource = () => number;

/** crypto.getRandomValues, buffered; values are used in order, one per draw. */
export function cryptoSource(): RandomSource {
  const buf = new Uint32Array(64);
  let i = buf.length;
  return () => {
    if (i === buf.length) {
      crypto.getRandomValues(buf);
      i = 0;
    }
    return buf[i++]!;
  };
}

const SPAN = 2 ** 32;

/** Uniform in [0, n) without modulo bias: values at or above the largest multiple of n below 2^32 are drawn again. */
export function uniform(n: number, next: RandomSource): number {
  if (!Number.isInteger(n) || n <= 0 || n > SPAN) throw new RangeError("passgen: bad range");
  const limit = SPAN - (SPAN % n);
  for (;;) {
    const v = next();
    if (v < limit) return v % n;
  }
}

function chars(o: GenOptions, next: RandomSource): string {
  const sets = classSets(o);
  const all = sets.join("");
  for (let attempt = 0; attempt < MAX_ATTEMPTS; attempt++) {
    let s = "";
    for (let i = 0; i < o.length; i++) s += all[uniform(all.length, next)];
    if (sets.every((c) => [...c].some((ch) => s.includes(ch)))) return s;
  }
  throw new Error("passgen: no password with every kind of character after many attempts");
}

function passphrase(o: GenOptions, words: readonly string[], next: RandomSource): string {
  if (words.length !== WORD_COUNT) throw new Error("passgen: the word list is incomplete");
  const out: string[] = [];
  for (let i = 0; i < o.words; i++) {
    const w = words[uniform(words.length, next)]!;
    out.push(o.capitalize ? w[0]!.toUpperCase() + w.slice(1) : w);
  }
  if (o.addDigit) {
    const pos = uniform(o.words, next);
    out[pos] += String(uniform(10, next));
  }
  return out.join(o.separator);
}

/** A password or passphrase (`words`: the EFF list, needed for passphrases only). */
export function generate(o: GenOptions, words: readonly string[] | null, next: RandomSource = cryptoSource()): string {
  check(o);
  if (o.kind === "passphrase") {
    if (!words) throw new Error("passgen: the word list is not loaded");
    return passphrase(o, words, next);
  }
  return chars(o, next);
}

const SETTINGS_KEY = "hush:generator";

/**
 * The last options (never a generated value), from localStorage. Anything malformed or out of
 * range falls back to the default for that field.
 */
export function loadOptions(): GenOptions {
  let raw: unknown = null;
  try {
    raw = JSON.parse(localStorage.getItem(SETTINGS_KEY) ?? "null");
  } catch {
    raw = null;
  }
  const o: GenOptions = { ...DEFAULT_OPTIONS };
  if (!raw || typeof raw !== "object" || (raw as { v?: unknown }).v !== 1) return o;
  const r = raw as Record<string, unknown>;
  const int = (v: unknown, min: number, max: number, d: number) =>
    typeof v === "number" && Number.isInteger(v) && v >= min && v <= max ? v : d;
  const bool = (v: unknown, d: boolean) => (typeof v === "boolean" ? v : d);
  o.kind = r.kind === "passphrase" ? "passphrase" : "chars";
  o.length = int(r.length, MIN_LENGTH, MAX_LENGTH, o.length);
  for (const c of CLASSES) o[c] = bool(r[c], o[c]);
  if (!CLASSES.some((c) => o[c])) for (const c of CLASSES) o[c] = true;
  o.avoidLookalikes = bool(r.avoidLookalikes, o.avoidLookalikes);
  o.words = int(r.words, MIN_WORDS, MAX_WORDS, o.words);
  o.separator = typeof r.separator === "string" && (SEPARATORS as readonly string[]).includes(r.separator) ? r.separator : o.separator;
  o.capitalize = bool(r.capitalize, o.capitalize);
  o.addDigit = bool(r.addDigit, o.addDigit);
  return o;
}

export function saveOptions(o: GenOptions) {
  try {
    localStorage.setItem(SETTINGS_KEY, JSON.stringify({ v: 1, ...o }));
  } catch {
    /* storage full or disabled: the options last for this page only */
  }
}
