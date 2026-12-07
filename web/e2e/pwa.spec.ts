/**
 * The installable app (src/sw, internal/server/pwa.go): the manifest, the service worker's
 * install, its offline page, and that it stores nothing but the build's files and that page.
 * The only spec that lets the worker run (playwright.config.ts blocks it for the others).
 */
import type { BrowserContext, Page } from "@playwright/test";
import { OPEN, SSO, createSecret, expect, signInInPage, test, uniqueEmail } from "./fixtures";
import { CLS_BUDGET, layoutShifts, recordLayoutShifts } from "./layout-shift";
import { checkScreen } from "./screen-checks";

test.use({ serviceWorkers: "allow" });

const touch = () => !!test.info().project.use.hasTouch;

/** Loads `url` and waits until the worker controls the page (it registers after the load). */
async function underWorker(page: Page, url: string) {
  await page.goto(url);
  await page.evaluate(() => navigator.serviceWorker.ready);
  await page.waitForFunction(() => navigator.serviceWorker.controller !== null);
}

/** Every URL path in the origin's Cache Storage. */
const cached = (page: Page) =>
  page.evaluate(async () => {
    const out: string[] = [];
    for (const name of await caches.keys()) for (const r of await (await caches.open(name)).keys()) out.push(new URL(r.url).pathname);
    return out.sort();
  });

/** Loads `url` without a connection; the worker answers. */
async function offline(context: BrowserContext, page: Page, url: string) {
  await context.setOffline(true);
  await page.goto(url);
}

test("the manifest names the app, and its icons load", async ({ page, request }) => {
  await page.goto(OPEN + "/");
  const href = await page.locator('link[rel="manifest"]').getAttribute("href");
  const res = await request.get(OPEN + href);
  expect(res.headers()["content-type"]).toBe("application/manifest+json");
  const m = (await res.json()) as { icons: { src: string; sizes: string; purpose?: string }[] };
  expect(m).toMatchObject({ id: "/", name: "Hush", start_url: "/", scope: "/", display: "standalone" });
  expect(m.icons.some((i) => i.sizes === "512x512" && i.purpose === "maskable")).toBe(true);
  for (const icon of m.icons) expect((await request.get(OPEN + icon.src)).ok(), icon.src).toBe(true);
  const touchIcon = await page.locator('link[rel="apple-touch-icon"]').getAttribute("href");
  expect((await request.get(OPEN + touchIcon)).headers()["content-type"]).toBe("image/png");
});

test("the worker stores this build's files and the offline page, nothing a visitor did", async ({ page }) => {
  await underWorker(page, OPEN + "/");
  // A secret created and opened under the worker: its page, its API calls, nothing of it is kept.
  const s = await createSecret(page, OPEN, { text: "never cached" });
  await page.goto(s.link);
  await page.getByRole("button", { name: "Reveal secret" }).click();
  await expect(page.getByLabel("Secret content")).toHaveText("never cached");
  const paths = await cached(page);
  expect(paths).toContain("/offline.html");
  expect(paths.some((p) => /^\/assets\/index-[\w-]+\.js$/.test(p))).toBe(true);
  expect(paths).toContain("/favicon.svg"); // offline.html's icon
  expect(paths.filter((p) => p !== "/offline.html" && p !== "/favicon.svg" && !p.startsWith("/assets/"))).toEqual([]);
  expect((await page.evaluate(() => caches.keys())).length).toBe(1);
});

test("a page load still comes from the server, once", async ({ page }) => {
  await underWorker(page, OPEN + "/");
  const documents: string[] = [];
  page.on("request", (r) => r.resourceType() === "document" && documents.push(r.url()));
  const res = await page.goto(OPEN + "/request");
  expect(res!.status()).toBe(200);
  expect(res!.headers()["content-security-policy"]).toContain("trusted-types hush-sw");
  await expect(page.getByRole("heading", { name: "Request a secret" })).toBeVisible();
  expect(documents).toEqual([OPEN + "/request"]);
});

// The sign-in redirects and the provider's callback are page loads too: with navigation preload each
// is requested once (a second callback request would find its state used up and fail).
test("signing in through the provider's pages works under the worker", async ({ page }) => {
  await underWorker(page, SSO + "/");
  await signInInPage(page, uniqueEmail("pwa"), "/dashboard");
  await expect(page).toHaveURL(SSO + "/dashboard");
  await expect(page.getByText(/Signed in as/)).toBeVisible();
  expect(await page.evaluate(() => navigator.serviceWorker.controller !== null)).toBe(true);
});

for (const [lang, s] of [
  ["en", { offline: "You're offline", retry: "Try again", reveal: "Reveal secret", content: "Secret content" }],
  ["de", { offline: "Sie sind offline", retry: "Erneut versuchen", reveal: "Geheimnis anzeigen", content: "Inhalt des Geheimnisses" }],
] as const) {
  test.describe(lang, () => {
    test.use({ locale: lang === "de" ? "de-DE" : "en-US" });

    test("offline: the offline page; Try again loads the link, its key included", async ({ page, context, browser, browserName }) => {
      // Playwright's Firefox keeps the worker's own requests online under setOffline (the page loads
      // from the server; only the app's API calls fail), so a lost connection can't be simulated.
      test.skip(browserName === "firefox", "setOffline doesn't reach the service worker in Playwright's Firefox");
      // Created in English (the helper's labels), opened in this test's language.
      const creator = await browser.newContext({ locale: "en-US" });
      const secret = await createSecret(await creator.newPage(), OPEN, { text: "after the outage" });
      await creator.close();
      await underWorker(page, OPEN + "/");
      await recordLayoutShifts(page);
      await offline(context, page, secret.link);
      await expect(page.getByRole("heading", { name: s.offline })).toBeVisible();
      expect(await page.locator("html").getAttribute("lang")).toBe(lang);
      // The top bar as on every page; no bundle runs, nothing moves.
      await expect(page.getByRole("navigation")).toBeVisible();
      expect(await page.evaluate(() => document.querySelectorAll("script[src]").length)).toBe(0);
      const { total, entries } = await layoutShifts(page);
      expect(total, JSON.stringify(entries)).toBeLessThan(CLS_BUDGET);
      await checkScreen(page, `${lang}: offline page`, touch());

      await context.setOffline(false);
      await page.getByRole("button", { name: s.retry }).click();
      // The app took the key from the fragment (and then removed it from the address bar).
      await expect(page).toHaveURL(secret.link.replace(/#.*/, ""));
      await page.getByRole("button", { name: s.reveal }).click();
      await expect(page.getByLabel(s.content)).toHaveText("after the outage");
    });
  });
}
