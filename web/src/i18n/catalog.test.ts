// @vitest-environment jsdom
import { afterEach, describe, expect, it } from "vitest";
import { ApiError, type ErrorCode } from "../api";
import { formatBytes, formatDateTime, formatDuration, formatRelative, unitName } from "../lib/format";
import { LANG_KEY, browserLang, detectLang, getLang, parseMessage, setLang, translate, translateIn as translateTyped, type Lang, type Msg, type MsgKey } from "./core";

const translateIn = translateTyped as (lang: Lang, key: MsgKey, vars?: Record<string, string | number>) => string;
import { de } from "./de";
import { en } from "./en";
import { CODE_MESSAGES, UiError, describeError } from "./errors";

const placeholders = (m: Msg) =>
  [...new Set((typeof m === "string" ? [m] : [m.one, m.other]).flatMap((s) => [...s.matchAll(/\{(\w+)\}/g)].map((x) => x[1])))].sort();

afterEach(() => {
  setLang("en");
  localStorage.clear();
});

describe("catalog parity (en ↔ de)", () => {
  const enKeys = Object.keys(en).sort();
  const deKeys = Object.keys(de).sort();

  it("has exactly the same keys", () => {
    expect(deKeys).toEqual(enKeys);
    expect(enKeys.length).toBeGreaterThan(300);
  });

  it.each(enKeys)("%s: same placeholders and plural shape, nothing empty", (k) => {
    const e = (en as Record<string, Msg>)[k]!;
    const d = (de as Record<string, Msg>)[k]!;
    expect(typeof d).toBe(typeof e);
    expect(placeholders(d)).toEqual(placeholders(e));
    for (const s of typeof d === "string" ? [d, e as string] : [d.one, d.other]) expect(s.trim()).not.toBe("");
    if (typeof e !== "string") expect(placeholders(e)).toContain("count");
  });

  it("German is formal throughout (Sie, never du)", () => {
    const informal = /\b(du|dich|dir|dein|deine|deinen|deinem|deiner|deines|euch|euer|eure)\b/i;
    const offenders = Object.entries(de)
      .flatMap(([k, m]) => (typeof m === "string" ? [[k, m]] : [[k, m.one], [k, m.other]]))
      .filter(([, s]) => informal.test(s!));
    expect(offenders).toEqual([]);
  });

  it("uses the agreed German terms", () => {
    const all = Object.values(de)
      .flatMap((m) => (typeof m === "string" ? [m] : [m.one, m.other]))
      .join("\n");
    for (const term of ["Geheimnis", "Link", "Passwort", "Lesebestätigung", "Anfrage", "Ablauf", "Einmal-"]) expect(all).toContain(term);
  });

  it("every server error code has a message in both languages", () => {
    for (const code of Object.keys(CODE_MESSAGES) as ErrorCode[]) {
      const key = CODE_MESSAGES[code];
      expect(translateIn("en", key)).not.toBe(key);
      expect(translateIn("de", key)).not.toBe(translateIn("en", key));
    }
  });
});

describe("messages", () => {
  it("parses placeholders without eval", () => {
    expect(parseMessage("a {x} b {y}")).toEqual(["a ", { name: "x" }, " b ", { name: "y" }]);
    expect(parseMessage("no vars")).toEqual(["no vars"]);
  });

  it("picks plural forms with Intl.PluralRules and formats numbers per language", () => {
    expect(translateIn("en", "layout.repliesWaiting", { count: 1 })).toBe(", 1 reply waiting");
    expect(translateIn("en", "layout.repliesWaiting", { count: 2 })).toBe(", 2 replies waiting");
    expect(translateIn("de", "layout.repliesWaiting", { count: 1 })).toBe(", 1 Antwort wartet");
    expect(translateIn("de", "layout.repliesWaiting", { count: 0 })).toBe(", 0 Antworten warten");
    expect(translateIn("en", "layout.repliesWaiting", { count: 1200 })).toBe(", 1,200 replies waiting");
    expect(translateIn("de", "layout.repliesWaiting", { count: 1200 })).toBe(", 1.200 Antworten warten");
  });

  it("follows the current language", () => {
    setLang("de");
    expect(translate("layout.navShare")).toBe("Teilen");
    expect(document.documentElement.lang).toBe("de");
    setLang("en");
    expect(translate("layout.navShare")).toBe("Share");
    expect(document.documentElement.lang).toBe("en");
  });
});

describe("language choice", () => {
  it("takes the first supported language from navigator.languages", () => {
    expect(browserLang(["de-AT", "en"])).toBe("de");
    expect(browserLang(["fr-FR", "en-GB", "de"])).toBe("en");
    expect(browserLang(["fr", "it"])).toBeNull();
    expect(browserLang(["DE_ch"])).toBe("de");
  });

  it("a saved switcher choice wins; English is the fallback", () => {
    expect(detectLang()).toBe("en"); // jsdom: navigator.languages = en-US
    localStorage.setItem(LANG_KEY, "de");
    expect(detectLang()).toBe("de");
    expect(detectLang(false)).toBe("en"); // switcher disabled: the saved choice no longer applies
    localStorage.setItem(LANG_KEY, "xx");
    expect(detectLang()).toBe("en");
  });

  it("persists only when asked", () => {
    setLang("de");
    expect(localStorage.getItem(LANG_KEY)).toBeNull();
    setLang("de", { persist: true });
    expect(localStorage.getItem(LANG_KEY)).toBe("de");
    expect(getLang()).toBe("de");
  });
});

describe("formatting (Intl)", () => {
  it("durations", () => {
    expect(formatDuration(3600, "de")).toBe("1 Stunde");
    expect(formatDuration(3 * 86400, "de")).toBe("3 Tage");
    expect(formatDuration(14 * 86400, "de")).toBe("2 Wochen");
    expect(formatDuration(90 * 60, "de")).toBe("90 Minuten");
    expect(formatDuration(7 * 86400, "en")).toBe("1 week");
    expect(unitName("hour", "de")).toBe("Stunden");
    expect(unitName("day", "en")).toBe("days");
  });

  it("byte sizes use the language's decimal separator", () => {
    expect(formatBytes(1536, "de")).toBe("1,5 KB");
    expect(formatBytes(3.5 * 1024 * 1024, "de")).toBe("3,5 MB");
    expect(formatBytes(5 * 1024 ** 5, "de")).toBe("5120 TB");
    expect(formatBytes(1536, "en")).toBe("1.5 KB");
  });

  it("relative times and dates", () => {
    const now = Date.parse("2026-01-01T12:00:00Z");
    const at = (s: number) => new Date(now + s * 1000).toISOString();
    expect(formatRelative(at(3 * 86400), now, "de")).toBe("in 3 Tagen");
    expect(formatRelative(at(-2 * 3600), now, "de")).toBe("vor 2 Stunden");
    expect(formatRelative(at(86400), now, "de")).toBe("morgen");
    expect(formatRelative(at(86400), now, "en")).toBe("tomorrow");
    expect(formatDateTime("2026-03-04T05:06:00Z", "de")).toMatch(/^\d{2}\.\d{2}\.2026, \d{2}:\d{2}$/);
  });
});

describe("errors are always shown in the UI language, never as raw server text", () => {
  it.each(Object.keys(CODE_MESSAGES) as ErrorCode[])("%s", (code) => {
    const e = new ApiError(500, code, "raw server English");
    for (const lang of ["en", "de"] as const) {
      const text = describeError(e, {}, lang);
      expect(text).not.toContain("raw server English");
      expect(text.length).toBeGreaterThan(5);
    }
  });

  it("rate limits include the Retry-After wait", () => {
    const e = new ApiError(429, "rate_limited", "slow down", 12);
    expect(describeError(e, {}, "en")).toBe("Too many requests. Try again in 12 s.");
    expect(describeError(e, {}, "de")).toBe("Zu viele Anfragen. Versuchen Sie es in 12 s erneut.");
  });

  it("client errors are translated when shown, not when thrown", () => {
    const e = new UiError("err.noUploadToken");
    expect(e.message).toBe("The server did not return an upload token.");
    expect(describeError(e, {}, "de")).toBe("Der Server hat kein Upload-Token zurückgegeben.");
  });

  it("unknown errors get a generic message", () => {
    expect(describeError(new Error("TypeError: x is undefined"), {}, "de")).toBe(translateIn("de", "err.unexpected"));
  });
});
