/** page.route helpers: rewrite /api/config, hang or fail API calls on purpose. */
import type { BrowserContext, Page, Route } from "@playwright/test";

type Json = Record<string, unknown>;

/** Rewrites the real server's /api/config answer (e.g. short timeouts, prefetchSecret off). */
export async function patchConfig(target: Page | BrowserContext, patch: (c: Json) => void) {
  await target.route("**/api/config", async (route) => {
    const res = await route.fetch();
    const json = (await res.json()) as Json;
    patch(json);
    await route.fulfill({ response: res, json });
  });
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
