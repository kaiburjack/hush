/**
 * A revealed secret is hidden when its page is left (pagehide), so a page restored from the
 * back/forward cache never shows it; "Show secret again" brings it back from memory (no
 * request: a one-time secret isn't lost while the tab is open). Playwright's Chrome disables the
 * back/forward cache, so the page-lifecycle events are dispatched by the test.
 */
import type { Page } from "@playwright/test";
import { OPEN, createSecret, expect, openFresh, test, testBytes } from "./fixtures";
import { CLS_BUDGET, layoutShifts, recordLayoutShifts, resetLayoutShifts } from "./layout-shift";
import { checkScreen } from "./screen-checks";

/** Leaves the page into the back/forward cache and comes back. */
async function leaveAndReturn(page: Page) {
  await page.evaluate(() => {
    window.dispatchEvent(new PageTransitionEvent("pagehide", { persisted: true }));
    window.dispatchEvent(new PageTransitionEvent("pageshow", { persisted: true }));
  });
}

async function expectNoShift(page: Page, label: string) {
  const { total, entries } = await layoutShifts(page);
  expect(total, `layout shifts on ${label}:\n${JSON.stringify(entries, null, 1)}`).toBeLessThan(CLS_BUDGET);
}

test.beforeEach(async ({ page }) => {
  await recordLayoutShifts(page);
});

test.describe("revealed secrets are hidden when the page is left", () => {
  test("text: gone from the DOM, shown again from memory without a request", async ({ page }) => {
    const secret = "bfcache-must-not-show-this";
    const s = await createSecret(page, OPEN, { text: secret });
    await openFresh(page, s.link);
    await page.getByRole("button", { name: "Reveal secret" }).click();
    await expect(page.getByLabel("Secret content")).toHaveText(secret);
    await resetLayoutShifts(page);

    await leaveAndReturn(page);
    const again = page.getByRole("button", { name: "Show secret again" });
    await expect(again).toBeFocused();
    await expect(page.getByText("Hidden when you left this page.")).toBeVisible();
    // Removed, not merely hidden by CSS.
    expect(await page.evaluate(() => document.body.textContent)).not.toContain(secret);
    expect(await page.evaluate(() => document.documentElement.outerHTML)).not.toContain(secret);
    await expectNoShift(page, "hidden on pagehide");
    await checkScreen(page, "hidden secret", !!test.info().project.use.hasTouch);

    const requests: string[] = [];
    page.on("request", (r) => requests.push(r.url()));
    await again.click();
    await expect(page.getByLabel("Secret content")).toHaveText(secret);
    await expect(page.getByRole("heading", { name: "Here's your secret" })).toBeFocused();
    expect(requests).toEqual([]);
    await expectNoShift(page, "shown again");

    // It was one-time: still burned on the server.
    await openFresh(page, s.link);
    await expect(page.getByRole("heading", { name: "This secret isn't available" })).toBeVisible();
  });

  test("file: its name and the sender's note are hidden too", async ({ page }) => {
    const name = "payroll-2027-confidential.bin";
    const note = "note-that-must-not-show";
    const s = await createSecret(page, OPEN, { file: { name, mimeType: "application/octet-stream", buffer: testBytes(2000) }, note });
    await openFresh(page, s.link);
    const dl = page.waitForEvent("download");
    await page.getByRole("button", { name: "Reveal and download" }).click();
    await dl;
    await expect(page.getByRole("heading", { name: "Your file is ready" })).toBeVisible();
    await expect(page.getByText(note)).toBeVisible();
    await resetLayoutShifts(page);

    await leaveAndReturn(page);
    await expect(page.getByRole("button", { name: "Show secret again" })).toBeFocused();
    const text = await page.evaluate(() => document.body.textContent ?? "");
    expect(text).not.toContain(name);
    expect(text).not.toContain(note);
    await expectNoShift(page, "file hidden");
    await page.getByRole("button", { name: "Show secret again" }).click();
    await expect(page.getByText(note)).toBeVisible();
    await expect(page.getByText(name)).toBeVisible();
  });
});
