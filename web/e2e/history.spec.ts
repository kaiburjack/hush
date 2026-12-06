/**
 * Back/forward after a reveal. Intended behaviour (DESIGN §3 "/s/:id": status first, an explicit
 * Reveal; lib/fragment.ts: the key leaves the address bar, a per-tab copy keeps reloads working):
 *
 * - a one-time secret never comes back: returning to its page shows "not available", and no
 *   second open request is made;
 * - a multi-view secret comes back sealed: nothing is opened (or counted) until Reveal is
 *   clicked again, and then it opens with the key kept for this tab;
 * - the key never reappears in the address bar or the history entry.
 *
 * Playwright's Chrome runs without the back/forward cache, so "back" after a full navigation
 * loads the page afresh (as in browsers that don't keep it).
 */
import type { Page } from "@playwright/test";
import { OPEN, createSecret, expect, openFresh, test } from "./fixtures";

/** Counts POST /api/secrets/{id}/open requests made by the page (views/burns). */
function countOpens(page: Page) {
  const opens = { n: 0 };
  page.on("request", (r) => {
    if (r.method() === "POST" && /\/api\/secrets\/[^/]+\/open$/.test(r.url())) opens.n++;
  });
  return opens;
}

async function reveal(page: Page, text: string) {
  await page.getByRole("button", { name: "Reveal secret" }).click();
  await expect(page.getByLabel("Secret content")).toHaveText(text);
  expect(new URL(page.url()).hash).toBe("");
}

test.describe("back and forward after a reveal", () => {
  test("one-time, in-app navigation: back shows 'not available', forward/back again opens nothing", async ({ page }) => {
    const s = await createSecret(page, OPEN, { text: "only once, really" });
    await openFresh(page, s.link);
    const opens = countOpens(page);
    await reveal(page, "only once, really");

    await page.getByRole("navigation", { name: "Main" }).getByRole("link", { name: "Share" }).click();
    await expect(page.getByRole("button", { name: "Encrypt and create link" })).toBeVisible();
    await page.goBack();
    await expect(page).toHaveURL(new RegExp(`/s/${s.id}$`));
    await expect(page.getByRole("heading", { name: "This secret isn't available" })).toBeVisible();
    await expect(page.getByText("only once, really")).toHaveCount(0);

    await page.goForward();
    await expect(page.getByRole("button", { name: "Encrypt and create link" })).toBeVisible();
    await page.goBack();
    await expect(page.getByRole("heading", { name: "This secret isn't available" })).toBeVisible();
    await expect(page.getByText("only once, really")).toHaveCount(0);
    expect(opens.n).toBe(1);
  });

  test("one-time, full page navigation: back and reload show 'not available'", async ({ page }) => {
    const s = await createSecret(page, OPEN, { text: "gone after one look" });
    await openFresh(page, s.link);
    const opens = countOpens(page);
    await reveal(page, "gone after one look");

    await page.goto(OPEN + "/help");
    await page.goBack();
    await expect(page).toHaveURL(new RegExp(`/s/${s.id}$`)); // no key in the restored entry
    await expect(page.getByRole("heading", { name: "This secret isn't available" })).toBeVisible();
    await expect(page.getByText("gone after one look")).toHaveCount(0);
    await page.reload();
    await expect(page.getByRole("heading", { name: "This secret isn't available" })).toBeVisible();
    await page.goForward();
    await expect(page).toHaveURL(OPEN + "/help");
    expect(opens.n).toBe(1);
  });

  test("multi-view: back shows it sealed again; nothing is opened until Reveal", async ({ page }) => {
    const s = await createSecret(page, OPEN, { text: "seen twice", multiView: true });
    await openFresh(page, s.link);
    const opens = countOpens(page);
    await reveal(page, "seen twice");

    await page.getByRole("navigation", { name: "Main" }).getByRole("link", { name: "Share" }).click();
    await expect(page.getByRole("button", { name: "Encrypt and create link" })).toBeVisible();
    await page.goBack();
    await expect(page.getByRole("button", { name: "Reveal secret" })).toBeVisible();
    await expect(page.getByLabel("Secret content")).toHaveCount(0);
    expect(opens.n).toBe(1);

    // A full navigation away and back: still sealed, still not opened.
    await page.goto(OPEN + "/help");
    await page.goBack();
    await expect(page.getByRole("button", { name: "Reveal secret" })).toBeVisible();
    await expect(page.getByLabel("Secret content")).toHaveCount(0);
    expect(new URL(page.url()).hash).toBe("");
    expect(opens.n).toBe(1);

    // Revealing again works with the key kept for this tab, and counts as a second view.
    await reveal(page, "seen twice");
    expect(opens.n).toBe(2);
    const tracking = await page.context().newPage();
    await tracking.goto(s.trackingLink!);
    await expect(tracking.getByText("Opened 2 times")).toBeVisible();
  });
});
