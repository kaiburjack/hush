/** Locale-aware formatting (Intl) for the current UI language. */
import { getLang, locale, type Lang } from "../i18n/core";

const cache = new Map<string, unknown>();
function cached<T>(key: string, make: () => T): T {
  let v = cache.get(key) as T | undefined;
  if (v === undefined) cache.set(key, (v = make()));
  return v;
}

const UNITS: [number, "week" | "day" | "hour" | "minute"][] = [
  [7 * 86400, "week"],
  [86400, "day"],
  [3600, "hour"],
  [60, "minute"],
];

function unit(n: number, u: "week" | "day" | "hour" | "minute", lang: Lang): string {
  const loc = locale(lang);
  return cached(`unit:${loc}:${u}`, () => new Intl.NumberFormat(loc, { style: "unit", unit: u, unitDisplay: "long" })).format(n);
}

/** "1 hour", "3 days", "2 weeks", "90 minutes" (or "1 Stunde", "3 Tage", …). */
export function formatDuration(seconds: number, lang: Lang = getLang()): string {
  for (const [size, name] of UNITS) {
    if (seconds >= size && seconds % size === 0) return unit(seconds / size, name, lang);
  }
  if (seconds >= 3600) return unit(Math.round(seconds / 3600), "hour", lang);
  return unit(Math.max(1, Math.round(seconds / 60)), "minute", lang);
}

/** Plural unit name for a custom-duration picker: "minutes", "Stunden", … */
export function unitName(u: "minute" | "hour" | "day", lang: Lang = getLang()): string {
  // The long unit text for 2, without the number ("2 hours" → "hours").
  return unit(2, u, lang).replace(/^[\d\s  ]+/, "");
}

const BYTE_UNITS = ["KB", "MB", "GB", "TB"];

/** "1.5 MB" (en) / "1,5 MB" (de). Binary multiples, one decimal under 100. */
export function formatBytes(n: number, lang: Lang = getLang()): string {
  const loc = locale(lang);
  const fmt = (x: number, digits: number) =>
    cached(`bytes:${loc}:${digits}`, () =>
      new Intl.NumberFormat(loc, { minimumFractionDigits: digits, maximumFractionDigits: digits, useGrouping: false }),
    ).format(x);
  if (!Number.isFinite(n) || n < 0) return "0 B";
  if (n < 1024) return `${fmt(Math.round(n), 0)} B`;
  let v = n / 1024;
  let i = 0;
  // Pick the unit after rounding, so 1048575 B is "1.0 MB", not "1024 KB".
  const round = (x: number) => (x >= 100 ? Math.round(x) : Math.round(x * 10) / 10);
  while (round(v) >= 1024 && i < BYTE_UNITS.length - 1) {
    v /= 1024;
    i++;
  }
  const r = round(v);
  return `${fmt(r, r >= 100 ? 0 : 1)} ${BYTE_UNITS[i]}`;
}

const REL: [number, Intl.RelativeTimeFormatUnit][] = [
  [86400 * 7, "week"],
  [86400, "day"],
  [3600, "hour"],
  [60, "minute"],
  [1, "second"],
];

/** "in 3 hours", "2 days ago" (or "in 3 Stunden", "vor 2 Tagen"). */
export function formatRelative(iso: string, now = Date.now(), lang: Lang = getLang()): string {
  const t = new Date(iso).getTime();
  if (Number.isNaN(t)) return "";
  const loc = locale(lang);
  const rtf = cached(`rel:${loc}`, () => new Intl.RelativeTimeFormat(loc, { numeric: "auto" }));
  const diff = (t - now) / 1000;
  const abs = Math.abs(diff);
  for (const [size, u] of REL) {
    if (abs >= size || u === "second") return rtf.format(Math.round(diff / size), u);
  }
  return rtf.format(0, "second");
}

export function formatDateTime(iso: string, lang: Lang = getLang()): string {
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return "";
  const loc = locale(lang);
  return cached(`dt:${loc}`, () => new Intl.DateTimeFormat(loc, { dateStyle: "medium", timeStyle: "short" })).format(d);
}
