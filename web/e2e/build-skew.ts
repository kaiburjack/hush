/**
 * Version skew (src/lib/buildWatch.ts): makes an API answer as if a new UI build were deployed
 * (X-Hush-Build rewritten on every API response) and drives the page's clock past the 60 s the
 * UI waits before it believes it.
 */
import type { Page } from "@playwright/test";
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { expect, test } from "./fixtures";
import { CLS_BUDGET, layoutShifts, resetLayoutShifts } from "./layout-shift";
import { checkScreen } from "./screen-checks";

export const NEW_BUILD = "0e2e0e2e0e2e";

/** The build ID the Vite build wrote into web/dist/index.html (and the e2e servers embed). */
export function distBuild(): string {
  const html = readFileSync(resolve(import.meta.dirname, "../dist/index.html"), "utf8");
  const id = /<meta name="hush-build" content="([0-9a-f]{12})">/.exec(html)?.[1];
  if (!id) throw new Error("web/dist/index.html has no hush-build meta");
  return id;
}

/** Every response of `api`'s /api/* now names NEW_BUILD (the page's own build stays the old one). */
export async function serveNewBuild(page: Page, api: string) {
  await page.route(`${api}/api/**`, async (route) => {
    const res = await route.fetch();
    await route.fulfill({ response: res, headers: { ...res.headers(), "x-hush-build": NEW_BUILD } });
  });
}

/** Marks the current document: gone after a full load, kept by in-app routing. */
export async function markDocument(page: Page) {
  await page.evaluate(() => {
    (window as unknown as { __e2eDoc?: number }).__e2eDoc = 1;
  });
}

export const sameDocument = (page: Page) => page.evaluate(() => (window as unknown as { __e2eDoc?: number }).__e2eDoc === 1);

export const reloadedFor = (page: Page) => page.evaluate(() => sessionStorage.getItem("hush:reloaded-for"));

/**
 * Creates a request on `origin` (it is then stored in this browser, so the shell re-checks it once
 * a minute) and moves the clock past a minute: by then the API has answered with NEW_BUILD three
 * times over more than 60 s. Returns once the next check has come back.
 */
export async function requestAndWait(page: Page, origin: string, api: string, s: { label: string; create: string; ready: string }) {
  await page.goto(origin + "/request");
  await page.getByLabel(s.label).fill("the staging password");
  await page.getByRole("button", { name: s.create }).click();
  await expect(page.getByRole("heading", { name: s.ready })).toBeVisible();
  await resetLayoutShifts(page);
  const polled = page.waitForResponse((r) => r.url().startsWith(`${api}/api/requests/`) && r.url().endsWith("/response"));
  await page.clock.fastForward(61_000);
  await polled;
}

/** The notice: visible, announced politely, focus untouched, nothing moved, mobile-sized. */
export async function expectNotice(page: Page, s: { title: string; announce: string; reload: string; dismiss: string }, label: string) {
  const focused = await page.evaluate(() => document.activeElement?.outerHTML.slice(0, 80));
  const notice = page.getByRole("region", { name: s.title });
  await expect(notice).toBeVisible();
  await expect(page.getByRole("status").filter({ hasText: s.announce })).toHaveCount(1);
  expect(await page.evaluate(() => document.activeElement?.outerHTML.slice(0, 80))).toBe(focused);
  for (const name of [s.reload, s.dismiss]) {
    const box = (await notice.getByRole("button", { name }).boundingBox())!;
    expect(box.height, `${name} height`).toBeGreaterThanOrEqual(44);
    expect(box.width, `${name} width`).toBeGreaterThanOrEqual(44);
  }
  const { total, entries } = await layoutShifts(page);
  expect(total, `layout shifts (${label}):\n${JSON.stringify(entries, null, 1)}`).toBeLessThan(CLS_BUDGET);
  await checkScreen(page, label, !!test.info().project.use.hasTouch);
}
