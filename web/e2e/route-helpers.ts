/** page.route helpers: rewrite /api/config, hang or fail API calls on purpose. */
import type { BrowserContext, Page, Route } from "@playwright/test";

type Json = Record<string, unknown>;

/** The config Hush embeds in every page (internal/server/prerender.go). */
const EMBEDDED_CONFIG = /(<script type="application\/json" id="hush-config">)([\s\S]*?)(<\/script>)/;
/** The boot script: the one inline script without a type. */
const BOOT_TAG = /<script(?![^>]*\b(?:src|type)=)[^>]*>/;
const PRERENDERED_VIEWS = /<template id="hush-pr-[a-z]+">[\s\S]*?<\/template>/g;

/** Rewrites the HTML of every page `target` loads; API calls, assets and redirects pass through. */
async function rewritePages(target: Page | BrowserContext, rewrite: (html: string) => string) {
  await target.route(
    (url) => !url.pathname.startsWith("/api/") && !url.pathname.startsWith("/assets/"),
    async (route) => {
      if (route.request().resourceType() !== "document") return route.fallback();
      const res = await route.fetch({ maxRedirects: 0 });
      if (!(res.headers()["content-type"] ?? "").startsWith("text/html")) return route.fulfill({ response: res });
      const headers = { ...res.headers() };
      delete headers["content-encoding"]; // route.fetch decoded the body
      delete headers["content-length"];
      await route.fulfill({ response: res, headers, body: rewrite(await res.text()) });
    },
  );
}

/** Sets (or removes) a valueless attribute of a tag. */
function flag(tag: string, attr: string, on: boolean) {
  const without = tag.replace(new RegExp(`\\s${attr}(?![-=\\w])`), "");
  return on ? without.replace(/>$/, ` ${attr}>`) : without;
}

/**
 * Rewrites the real server's config (e.g. short timeouts, prefetchSecret off) where the app reads
 * it: the copy Hush embeds in every page, and /api/config, which the app loads without one (a
 * separately hosted UI). The boot script's switcher flags follow the patched `ui`, as Hush
 * renders them for such a config.
 */
export async function patchConfig(target: Page | BrowserContext, patch: (c: Json) => void) {
  await target.route("**/api/config", async (route) => {
    const res = await route.fetch();
    const json = (await res.json()) as Json;
    patch(json);
    await route.fulfill({ response: res, json });
  });
  await rewritePages(target, (html) => {
    const m = EMBEDDED_CONFIG.exec(html);
    if (!m) return html;
    const cfg = JSON.parse(m[2]!) as Json;
    patch(cfg);
    const ui = (cfg.ui ?? {}) as Json;
    return html
      .replace(EMBEDDED_CONFIG, (_all, open: string, _json: string, close: string) => open + JSON.stringify(cfg).replaceAll("<", "\\u003c") + close)
      .replace(BOOT_TAG, (tag) => flag(flag(tag, "data-theme-switcher", ui.themeSwitcher === true), "data-lang-switcher", ui.languageSwitcher === true));
  });
}

/**
 * Serves the pages as the plain shell (no prerendered views, no embedded config), as on a
 * separately hosted UI: the app then loads /api/config itself before drawing anything.
 */
export async function plainShell(target: Page | BrowserContext) {
  await rewritePages(target, (html) => html.replace(PRERENDERED_VIEWS, "").replace(EMBEDDED_CONFIG, ""));
}

/**
 * Shortest server deadlines the client accepts: it then gives up after 15 s on API calls and
 * after 30 s without progress on transfers (the client always waits longer than the server).
 */
export const shortTimeouts = (c: Json) => {
  c.timeouts = { apiMs: 1, transferIdleMs: 1 };
};

/** A request that never gets an answer (a hung server). */
export const hang = (_route: Route) => new Promise<void>(() => undefined);

export const apiError = (status: number, code?: string, headers: Record<string, string> = {}) => (route: Route) =>
  route.fulfill({
    status,
    headers: { "Content-Type": "application/json", ...headers },
    body: JSON.stringify({ error: "raw server English", ...(code ? { code } : {}) }),
  });
