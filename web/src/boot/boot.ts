/**
 * What the boot script of a prerendered page does (src/boot/inline.ts runs it with its own data
 * attributes; see there).
 */
import { detectLang } from "../i18n/detect";
import { cryptoSupport } from "../lib/cryptoSupport";
import { applyColors, applyThemeChoice, themeChoice } from "../lib/theme";

/** The server's settings for the page (internal/server/prerender.go bootScriptTag). */
export interface BootOptions {
  primary?: string;
  accent?: string;
  mode?: string;
  /** Present: the visitor's saved light/dark choice applies (ui.theme_switcher). */
  themeSwitcher?: string;
  /** Present: the visitor's saved language applies (ui.language_switcher). */
  langSwitcher?: string;
}

export function boot(opts: BootOptions) {
  applyColors(opts.primary, opts.accent);
  applyThemeChoice(themeChoice(opts.themeSwitcher !== undefined, opts.mode));
  const lang = detectLang(opts.langSwitcher !== undefined);
  document.documentElement.lang = lang;
  const root = document.getElementById("root");
  const view = document.getElementById(`hush-pr-${lang}`);
  // Without WebCrypto most pages show a notice instead (NeedsCrypto): leave the drawing to the app.
  if (root && !root.firstChild && view instanceof HTMLTemplateElement && cryptoSupport() === "ok") {
    root.append(view.content.cloneNode(true));
  }
}
