/**
 * W2: policy.prefetchSecret = false (Yopass --prefetch-secret=false). The server then answers
 * the status endpoint with 404 for everything, so the opener must skip it, warn generically,
 * open directly and only then ask for a password. The flag is injected into /api/config (at the
 * top level and under `policy`, as servers may send either), and the status endpoint is made to
 * 404 like such a server would.
 */
import type { Page } from "@playwright/test";
import { readFileSync } from "node:fs";
import { OPEN, createSecret, expect, openFresh, test, testBytes } from "./fixtures";
import { CLS_BUDGET, layoutShifts, recordLayoutShifts } from "./layout-shift";
import { patchConfig } from "./route-helpers";
import { checkScreen } from "./screen-checks";

const touch = () => !!test.info().project.use.hasTouch;

async function check(page: Page, label: string) {
  await page.waitForTimeout(300);
  const { total, entries } = await layoutShifts(page);
  expect(total, `layout shifts on ${label}:\n${JSON.stringify(entries, null, 1)}`).toBeLessThan(CLS_BUDGET);
  await checkScreen(page, label, touch());
}

/** Turns prefetch off for this page and counts status lookups (which must not happen). */
async function blind(page: Page, where: "top" | "policy") {
  await patchConfig(page, (c) => {
    if (where === "top") c.prefetchSecret = false;
    else (c.policy as Record<string, unknown>).prefetchSecret = false;
  });
  const status = { calls: 0 };
  await page.route(/\/api\/secrets\/[^/]+$/, (route) => {
    if (route.request().method() !== "GET") return route.continue();
    status.calls++;
    return route.fulfill({ status: 404, contentType: "application/json", body: JSON.stringify({ error: "not found", code: "not_found" }) });
  });
  await recordLayoutShifts(page);
  return status;
}

for (const where of ["top", "policy"] as const) {
  test.describe(`prefetchSecret off (flag ${where === "top" ? "at the top level" : "under policy"})`, () => {
    test("text: generic warning, open directly, then gone", async ({ page }) => {
      const s = await createSecret(page, OPEN, { text: "blind secret" });
      const status = await blind(page, where);
      await openFresh(page, s.link);
      await expect(page.getByText(/This secret may only be viewable once/)).toBeVisible();
      await expect(page.getByText("Expires")).toHaveCount(0);
      await check(page, "blind: sealed");
      await page.getByRole("button", { name: "Reveal secret" }).click();
      await expect(page.getByLabel("Secret content")).toHaveText("blind secret");
      await check(page, "blind: revealed");
      await openFresh(page, s.link);
      await page.getByRole("button", { name: "Reveal secret" }).click();
      await expect(page.getByRole("heading", { name: "This secret isn't available" })).toBeVisible();
      await check(page, "blind: gone");
      expect(status.calls).toBe(0);
    });

    test("password: optional field from the start, asked for after fetching without moving the button; a wrong one is re-entered without fetching again", async ({ page }) => {
      const s = await createSecret(page, OPEN, { text: "blind with password", password: "right" });
      const status = await blind(page, where);
      let opens = 0;
      page.on("request", (r) => {
        if (r.method() === "POST" && r.url().endsWith(`/api/secrets/${s.id}/open`)) opens++;
      });
      // A slow open: the answer (a password is needed) arrives well after the click.
      await page.route(/\/api\/secrets\/[^/]+\/open$/, async (route) => {
        await new Promise((r) => setTimeout(r, 1500));
        await route.continue();
      });
      await openFresh(page, s.link);
      const pw = page.getByLabel("Password", { exact: true });
      // Nothing is known before fetching: the (optional) field is there from the start.
      await expect(pw).toBeVisible();
      await expect(pw).toBeEmpty();
      const button = page.locator("form.sealed button[type=submit]");
      // Page coordinates: on a short screen the click scrolls the button into view.
      const buttonAt = () =>
        button.evaluate((b) => {
          const r = b.getBoundingClientRect();
          return { x: r.left + window.scrollX, y: r.top + window.scrollY };
        });
      const before = await buttonAt();
      await page.getByRole("button", { name: "Reveal secret" }).click();
      await expect(page.getByRole("alert")).toContainText("protected with a password");
      await expect(page.getByText(/held only in this tab/)).toBeVisible();
      // The late answer moves nothing: the button is where it was (CLS misses a replaced element).
      const after = await buttonAt();
      expect(Math.abs(after.y - before.y), `button moved from y=${before.y} to y=${after.y}`).toBeLessThan(1);
      expect(Math.abs(after.x - before.x), `button moved from x=${before.x} to x=${after.x}`).toBeLessThan(1);
      await check(page, "blind: password asked");
      await pw.fill("wrong");
      await page.getByRole("button", { name: "Try again" }).click();
      await expect(page.getByRole("alert")).toContainText("isn't right");
      await check(page, "blind: wrong password");
      await pw.fill("right");
      await page.getByRole("button", { name: "Try again" }).click();
      await expect(page.getByLabel("Secret content")).toHaveText("blind with password");
      expect(opens).toBe(1);
      expect(status.calls).toBe(0);
    });

    test("file: opened directly and downloaded", async ({ page }) => {
      const data = testBytes(120_000, 11);
      const s = await createSecret(page, OPEN, { file: { name: "blind.bin", mimeType: "application/octet-stream", buffer: data } });
      const status = await blind(page, where);
      await openFresh(page, s.link);
      await check(page, "blind file: sealed");
      const dl = page.waitForEvent("download");
      await page.getByRole("button", { name: "Reveal secret" }).click();
      const file = await (await dl).path();
      expect(Buffer.compare(readFileSync(file!), data)).toBe(0);
      await expect(page.getByRole("heading", { name: "Your file is ready" })).toBeVisible();
      await check(page, "blind file: downloaded");
      expect(status.calls).toBe(0);
    });

    test("separate key: pasted, then opened", async ({ page }) => {
      const s = await createSecret(page, OPEN, { text: "blind, key apart", separateKey: true });
      await blind(page, where);
      await openFresh(page, s.link);
      await page.getByLabel("Decryption key").fill(s.key!);
      await check(page, "blind: key entered");
      await page.getByRole("button", { name: "Reveal secret" }).click();
      await expect(page.getByLabel("Secret content")).toHaveText("blind, key apart");
    });
  });
}
