/**
 * Tiny typed i18n (DESIGN §4.12): flat message catalogs per language (`en.ts`, `de.ts`), `{name}`
 * placeholders, plural forms picked with Intl.PluralRules, and the current language as a small
 * external store. No eval, no innerHTML: interpolation is plain string replacement (and React
 * nodes for rich messages, see react.tsx).
 */
import { de } from "./de";
import { en } from "./en";

export type Lang = "en" | "de";
export const LANGS: readonly Lang[] = ["en", "de"];
/** Each language's own name, shown in the switcher. */
export const LANG_NAMES: Record<Lang, string> = { en: "English", de: "Deutsch" };
export const LANG_KEY = "hush:lang";

export type PluralMsg = { readonly one: string; readonly other: string };
export type Msg = string | PluralMsg;
export type Catalog = typeof en;
export type MsgKey = keyof Catalog;

type Ph<S> = S extends `${string}{${infer P}}${infer R}` ? P | Ph<R> : never;
/** Placeholder names of a message (both plural forms together). */
export type Placeholders<V> = V extends string ? Ph<V> : V extends PluralMsg ? Ph<V["one"]> | Ph<V["other"]> : never;
export type Vars<K extends MsgKey> = { [P in Placeholders<Catalog[K]>]: string | number };
/** `t(key)` for messages without placeholders, `t(key, vars)` (all required) otherwise. */
export type TArgs<K extends MsgKey> = [Placeholders<Catalog[K]>] extends [never] ? [] : [vars: Vars<K>];

const catalogs: Record<Lang, Record<string, Msg>> = { en, de };

export function isLang(v: unknown): v is Lang {
  return v === "en" || v === "de";
}

export function storedLang(): Lang | null {
  try {
    const v = localStorage.getItem(LANG_KEY);
    return isLang(v) ? v : null;
  } catch {
    return null;
  }
}

/** First supported language in the browser's preference list. */
export function browserLang(languages?: readonly string[]): Lang | null {
  let list = languages;
  if (!list) {
    try {
      list = navigator.languages?.length ? navigator.languages : [navigator.language];
    } catch {
      list = [];
    }
  }
  for (const l of list) {
    const primary = (l ?? "").toLowerCase().split(/[-_]/)[0];
    if (isLang(primary)) return primary;
  }
  return null;
}

/**
 * The language to use: the visitor's saved switcher choice (when the switcher is allowed), then
 * navigator.languages, then English.
 */
export function detectLang(useSaved = true): Lang {
  return (useSaved ? storedLang() : null) ?? browserLang() ?? "en";
}

let current: Lang = detectLang();
const listeners = new Set<() => void>();

export function getLang(): Lang {
  return current;
}

/** BCP 47 tag for Intl (dates, numbers, plural rules). */
export function locale(lang: Lang = current): string {
  return lang === "de" ? "de-DE" : "en";
}

export function subscribeLang(fn: () => void): () => void {
  listeners.add(fn);
  return () => listeners.delete(fn);
}

function applyDocumentLang(lang: Lang) {
  try {
    document.documentElement.lang = lang;
  } catch {
    /* no DOM */
  }
}

/** Switches the language everywhere; `persist` saves it as the visitor's choice. */
export function setLang(lang: Lang, { persist = false }: { persist?: boolean } = {}) {
  if (persist) {
    try {
      localStorage.setItem(LANG_KEY, lang);
    } catch {
      /* storage disabled: the choice lasts for this page only */
    }
  }
  applyDocumentLang(lang);
  if (lang === current) return;
  current = lang;
  for (const fn of listeners) fn();
}

applyDocumentLang(current);

const pluralRules = new Map<string, Intl.PluralRules>();
const numberFormats = new Map<string, Intl.NumberFormat>();

export function formatNumber(n: number, lang: Lang = current): string {
  const loc = locale(lang);
  let f = numberFormats.get(loc);
  if (!f) numberFormats.set(loc, (f = new Intl.NumberFormat(loc)));
  return f.format(n);
}

function pick(msg: Msg, count: unknown, lang: Lang): string {
  if (typeof msg === "string") return msg;
  const loc = locale(lang);
  let pr = pluralRules.get(loc);
  if (!pr) pluralRules.set(loc, (pr = new Intl.PluralRules(loc)));
  return pr.select(Number(count)) === "one" ? msg.one : msg.other;
}

/** The raw message (plural form picked), before placeholders are filled. */
export function rawMessage(key: MsgKey, vars: Record<string, unknown> | undefined, lang: Lang = current): string {
  const msg = catalogs[lang][key] ?? catalogs.en[key] ?? key;
  return pick(msg, vars?.count, lang);
}

/** Splits a message into literal text and placeholder names: "a {x} b" → ["a ", {name: "x"}, " b"]. */
export function parseMessage(s: string): (string | { name: string })[] {
  const out: (string | { name: string })[] = [];
  const re = /\{([A-Za-z0-9_]+)\}/g;
  let last = 0;
  for (let m = re.exec(s); m; m = re.exec(s)) {
    if (m.index > last) out.push(s.slice(last, m.index));
    out.push({ name: m[1]! });
    last = m.index + m[0].length;
  }
  if (last < s.length) out.push(s.slice(last));
  return out;
}

function fill(v: unknown, lang: Lang): string {
  return typeof v === "number" ? formatNumber(v, lang) : String(v ?? "");
}

/** Translates `key` in the current language. Numbers are formatted for the language. */
export function translate<K extends MsgKey>(key: K, ...args: TArgs<K>): string {
  return translateIn(current, key, ...args);
}

export function translateIn<K extends MsgKey>(lang: Lang, key: K, ...args: TArgs<K>): string {
  const vars = args[0] as Record<string, unknown> | undefined;
  return parseMessage(rawMessage(key, vars, lang))
    .map((p) => (typeof p === "string" ? p : vars && p.name in vars ? fill(vars[p.name], lang) : `{${p.name}}`))
    .join("");
}

/** Untyped lookup for keys built at runtime; falls back to `fallback` when unknown. */
export function hasKey(key: string): key is MsgKey {
  return key in catalogs.en;
}
