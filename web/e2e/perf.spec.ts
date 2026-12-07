/**
 * Performance: Core Web Vitals measured in real Chrome with the `web-vitals` library under
 * PageSpeed-like mobile throttling, plus Lighthouse audits (the engine behind PageSpeed
 * Insights, which can't reach a local server) for performance, accessibility, best practices
 * and SEO.
 *
 * Runs as its own Playwright project after the functional suite, one test at a time, so other
 * tests don't compete for CPU and skew the numbers:
 *
 *   npm run test:perf
 */
import { readFileSync } from "node:fs";
import { createRequire } from "node:module";
import { dirname, join } from "node:path";
import type { Browser, BrowserContext, Page } from "@playwright/test";
import * as chromeLauncher from "chrome-launcher";
import lighthouse, { desktopConfig } from "lighthouse";
import { OPEN, createSecret, expect, test } from "./fixtures";

// The IIFE build isn't in the package's "exports", so locate it next to the main entry.
const require = createRequire(import.meta.url);
const WEB_VITALS = readFileSync(join(dirname(require.resolve("web-vitals")), "web-vitals.iife.js"), "utf8");

// Core Web Vitals "good" thresholds (https://web.dev/articles/vitals). FCP and TTFB are
// diagnostic metrics, held to their "needs improvement" upper bounds.
const GOOD = { LCP: 2500, INP: 200, CLS: 0.1 };
const DIAGNOSTIC = { FCP: 3000, TTFB: 1800 };

// Lighthouse's mobile throttling preset ("Slow 4G", 4x CPU slowdown).
const SLOW_4G = { latency: 150, downloadThroughput: (1.6 * 1024 * 1024) / 8, uploadThroughput: (750 * 1024) / 8 };

type Vitals = Partial<Record<"LCP" | "INP" | "CLS" | "FCP" | "TTFB", number>>;

async function vitalsContext(browser: Browser, mobile: boolean): Promise<BrowserContext> {
  const ctx = await browser.newContext(
    mobile ? { viewport: { width: 412, height: 823 }, deviceScaleFactor: 1.75, isMobile: true, hasTouch: true } : { viewport: { width: 1350, height: 940 } },
  );
  // Injected via CDP before any page script runs, so it isn't subject to the page's CSP.
  await ctx.addInitScript({
    content: `${WEB_VITALS}
      window.__vitals = {};
      const keep = (m) => { window.__vitals[m.name] = m.value; };
      for (const fn of ["onLCP", "onINP", "onCLS", "onFCP", "onTTFB"]) webVitals[fn](keep, { reportAllChanges: true });`,
  });
  return ctx;
}

async function throttle(page: Page) {
  const cdp = await page.context().newCDPSession(page);
  await cdp.send("Network.enable");
  await cdp.send("Network.emulateNetworkConditions", { offline: false, ...SLOW_4G });
  await cdp.send("Emulation.setCPUThrottlingRate", { rate: 4 });
}

/** Waits until the page has loaded and gone idle, as a real user would before typing. */
async function settle(page: Page) {
  await page.waitForLoadState("load");
  await page.evaluate(() => new Promise((r) => requestIdleCallback(() => r(null), { timeout: 2000 })));
}

/** Finalises LCP/CLS/INP the way a real tab does when the user leaves it. */
async function collect(page: Page): Promise<Vitals> {
  await page.evaluate(() => new Promise((r) => requestAnimationFrame(() => setTimeout(r, 100))));
  await page.evaluate(() => {
    Object.defineProperty(document, "visibilityState", { value: "hidden", configurable: true });
    document.dispatchEvent(new Event("visibilitychange"));
  });
  return page.evaluate(() => (window as unknown as { __vitals: Vitals }).__vitals);
}

function expectGood(v: Vitals, label: string) {
  const r = (n?: number) => (n === undefined ? n : Math.round(n * 1000) / 1000);
  console.log(`[vitals] ${label}: LCP=${r(v.LCP)} INP=${r(v.INP)} CLS=${r(v.CLS)} FCP=${r(v.FCP)} TTFB=${r(v.TTFB)}`);
  test.info().annotations.push({ type: "vitals", description: `${label}: ${JSON.stringify(v)}` });
  for (const m of ["LCP", "INP", "FCP", "TTFB"] as const) expect(v[m], `${label} ${m} reported`).toBeDefined();
  expect.soft(v.LCP!, `${label} LCP`).toBeLessThanOrEqual(GOOD.LCP);
  expect.soft(v.INP!, `${label} INP`).toBeLessThanOrEqual(GOOD.INP);
  expect.soft(v.CLS ?? 0, `${label} CLS`).toBeLessThanOrEqual(GOOD.CLS);
  expect.soft(v.FCP!, `${label} FCP`).toBeLessThanOrEqual(DIAGNOSTIC.FCP);
  expect.soft(v.TTFB!, `${label} TTFB`).toBeLessThanOrEqual(DIAGNOSTIC.TTFB);
}

test.describe("Core Web Vitals (mobile: Slow 4G + 4x CPU, like PageSpeed)", () => {
  test("create page: load, typing and toggling options", async ({ browser }) => {
    const ctx = await vitalsContext(browser, true);
    const page = await ctx.newPage();
    await throttle(page);
    await page.goto(OPEN + "/");
    await expect(page.getByLabel("Secret", { exact: true })).toBeVisible({ timeout: 20_000 });
    await settle(page);
    await page.getByLabel("Secret", { exact: true }).click();
    await page.keyboard.type("hello vitals");
    await page.getByRole("switch", { name: /Require a password/ }).click();
    await page.getByRole("tab", { name: "File" }).click();
    expectGood(await collect(page), "create (mobile)");
    await ctx.close();
  });

  test("open page: load, reveal and hide", async ({ browser, page: setup }) => {
    const s = await createSecret(setup, OPEN, { text: "vitals reveal", multiView: true });
    const ctx = await vitalsContext(browser, true);
    const page = await ctx.newPage();
    await throttle(page);
    await page.goto(s.link);
    await expect(page.getByRole("button", { name: "Reveal secret" })).toBeVisible({ timeout: 20_000 });
    await settle(page);
    await page.getByRole("button", { name: "Reveal secret" }).click();
    await expect(page.getByLabel("Secret content")).toHaveText("vitals reveal");
    await page.getByRole("button", { name: "Hide" }).click();
    expectGood(await collect(page), "open (mobile)");
    await ctx.close();
  });

  test("request page: load and type a label", async ({ browser }) => {
    const ctx = await vitalsContext(browser, true);
    const page = await ctx.newPage();
    await throttle(page);
    await page.goto(OPEN + "/request");
    await expect(page.getByLabel("What do you need?")).toBeVisible({ timeout: 20_000 });
    await settle(page);
    await page.getByLabel("What do you need?").click();
    await page.keyboard.type("perf");
    expectGood(await collect(page), "request (mobile)");
    await ctx.close();
  });

  test("desktop, unthrottled: well inside budget", async ({ browser }) => {
    const ctx = await vitalsContext(browser, false);
    const page = await ctx.newPage();
    await page.goto(OPEN + "/");
    await settle(page);
    await page.getByLabel("Secret", { exact: true }).click();
    await page.keyboard.type("fast");
    const v = await collect(page);
    expectGood(v, "create (desktop)");
    expect(v.LCP!).toBeLessThanOrEqual(1000);
    expect(v.INP!).toBeLessThanOrEqual(100);
    await ctx.close();
  });
});

test.describe("page weight", () => {
  test("first load stays small and entirely first-party", async ({ browser }) => {
    const ctx = await browser.newContext();
    const page = await ctx.newPage();
    // Collected as promises and awaited below: an async listener could still be reading the
    // last sizes when the test sums them up.
    const pending: Promise<{ url: string; type: string; bytes: number }>[] = [];
    page.on("requestfinished", (r) => {
      pending.push(
        r.sizes().then((sizes) => ({ url: r.url(), type: r.resourceType(), bytes: sizes.responseBodySize + sizes.responseHeadersSize })),
      );
    });
    await page.goto(OPEN + "/");
    await expect(page.getByLabel("Secret", { exact: true })).toBeVisible();
    await page.waitForLoadState("networkidle");
    const requests = await Promise.all(pending);
    const origins = new Set(requests.map((r) => new URL(r.url).origin));
    expect([...origins], "no third-party requests (privacy and speed)").toEqual([OPEN]);
    expect(requests.length, "request count").toBeLessThanOrEqual(8);
    const total = (t: string) => requests.filter((r) => r.type === t).reduce((n, r) => n + r.bytes, 0);
    console.log(`[weight] script=${total("script")} stylesheet=${total("stylesheet")} total=${requests.reduce((n, r) => n + r.bytes, 0)}`);
    expect(total("script"), "JS bytes on the wire").toBeLessThanOrEqual(400 * 1024);
    expect(total("stylesheet"), "CSS bytes on the wire").toBeLessThanOrEqual(40 * 1024);
    await ctx.close();
  });

  test("pages ask search engines not to index them", async ({ request }) => {
    const html = await (await request.get(OPEN + "/s/AAAAAAAAAAAAAAAAAAAAAA")).text();
    expect(html).toContain('<meta name="robots" content="noindex, nofollow"');
  });

  test("hashed assets are cached immutably; the HTML shell is revalidated", async ({ request }) => {
    const html = await request.get(OPEN + "/");
    expect(html.headers()["cache-control"]).toBe("no-cache");
    const body = await html.text();
    for (const asset of body.match(/\/assets\/[^"]+\.(js|css)/g) ?? []) {
      expect((await request.get(OPEN + asset)).headers()["cache-control"], asset).toBe("public, max-age=31536000, immutable");
    }
  });
});

type LhResult = { categories: Record<string, { score: number | null; auditRefs: { id: string }[] }>; audits: Record<string, { score: number | null; numericValue?: number; displayValue?: string; title: string }> };

async function runLighthouse(url: string, formFactor: "mobile" | "desktop"): Promise<LhResult> {
  const chrome = await chromeLauncher.launch({ chromeFlags: ["--headless=new", "--no-first-run", "--disable-extensions"] });
  try {
    const result = await lighthouse(
      url,
      { port: chrome.port, output: "json", logLevel: "error", onlyCategories: ["performance", "accessibility", "best-practices", "seo"] },
      formFactor === "desktop" ? desktopConfig : undefined,
    );
    return result!.lhr as unknown as LhResult;
  } finally {
    chrome.kill();
  }
}

function report(lhr: LhResult, label: string) {
  const scores = Object.fromEntries(Object.entries(lhr.categories).map(([k, v]) => [k, Math.round((v.score ?? 0) * 100)]));
  const metrics = ["first-contentful-paint", "largest-contentful-paint", "total-blocking-time", "cumulative-layout-shift", "speed-index"]
    .map((id) => `${id}=${lhr.audits[id]?.displayValue ?? "?"}`)
    .join(" ");
  const failing = Object.entries(lhr.audits)
    .filter(([, a]) => a.score !== null && a.score < 0.9)
    .map(([id]) => id);
  console.log(`[lighthouse] ${label}: ${JSON.stringify(scores)} ${metrics}\n  below 90: ${failing.join(", ")}`);
  return { scores, failing };
}

test.describe("Lighthouse (PageSpeed Insights engine)", () => {
  test.setTimeout(180_000);

  for (const formFactor of ["mobile", "desktop"] as const) {
    test(`create page, ${formFactor}`, async () => {
      const lhr = await runLighthouse(OPEN + "/", formFactor);
      const { scores } = report(lhr, `create (${formFactor})`);
      expect(scores.performance, "performance").toBeGreaterThanOrEqual(formFactor === "mobile" ? 90 : 95);
      expect(scores.accessibility, "accessibility").toBe(100);
      expect(scores["best-practices"], "best practices").toBeGreaterThanOrEqual(95);
      // Secret pages are deliberately `noindex` (links must never end up in search results), which
      // caps the SEO category. Every other SEO audit must pass.
      const seoFailures = lhr.categories.seo!.auditRefs
        .map((a) => a.id)
        .filter((id) => lhr.audits[id]?.score !== null && (lhr.audits[id]?.score ?? 1) < 1);
      expect(seoFailures.filter((id) => !["is-crawlable", "meta-description"].includes(id)), "SEO audits").toEqual([]);
      expect(lhr.audits["is-crawlable"]!.score, "noindex is intentional").toBe(0);
      expect(lhr.audits["largest-contentful-paint"]!.numericValue!).toBeLessThanOrEqual(GOOD.LCP);
      expect(lhr.audits["cumulative-layout-shift"]!.numericValue!).toBeLessThanOrEqual(GOOD.CLS);
      expect(lhr.audits["total-blocking-time"]!.numericValue!, "TBT (lab proxy for INP)").toBeLessThanOrEqual(200);
    });
  }

  test("secret page (sealed), mobile", async ({ page }) => {
    const s = await createSecret(page, OPEN, { text: "lighthouse", multiView: true });
    const lhr = await runLighthouse(s.link, "mobile");
    const { scores } = report(lhr, "open (mobile)");
    expect(scores.performance, "performance").toBeGreaterThanOrEqual(90);
    expect(scores.accessibility, "accessibility").toBe(100);
    expect(scores["best-practices"], "best practices").toBeGreaterThanOrEqual(95);
  });
});
