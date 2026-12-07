/**
 * Which language a visitor gets. Dependency-free: besides the app (core.ts), the boot script the
 * server inlines into prerendered pages (src/boot/inline.ts) runs this same code before the first
 * paint, so the prerendered view and the app's first render are in the same language.
 */
export type Lang = "en" | "de";
export const LANG_KEY = "hush:lang";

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
