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
  /** Present: offline.html, where no app runs (src/sw/worker.ts). */
  offline?: string;
}

export function boot(opts: BootOptions) {
  applyColors(opts.primary, opts.accent);
  applyThemeChoice(themeChoice(opts.themeSwitcher !== undefined, opts.mode));
  const lang = detectLang(opts.langSwitcher !== undefined);
  document.documentElement.lang = lang;
  const root = document.getElementById("root");
  const view = document.getElementById(`hush-pr-${lang}`);
  const offline = opts.offline !== undefined;
  // Without WebCrypto most pages show a notice instead (NeedsCrypto): leave the drawing to the app.
  // Offline no app runs: the view is all there is.
  if (root && !root.firstChild && view instanceof HTMLTemplateElement && (offline || cryptoSupport() === "ok")) {
    root.append(view.content.cloneNode(true));
  }
  // "Try again" reloads: the same URL, fragment included (a link would drop it, and a secret's key).
  if (offline) root?.querySelector("[data-reload]")?.addEventListener("click", () => location.reload());
}
