/**
 * W1 network robustness against a misbehaving server (page.route): automatic retries of
 * idempotent GETs, client deadlines for hung calls and stalled transfers, manual retry and
 * cancel buttons, and the new error codes. Every state is checked for layout shifts, and on the
 * phone/tablet projects for overflow and tap targets.
 */
import type { Page } from "@playwright/test";
import { OPEN, createSecret, expect, openFresh, test, testBytes } from "./fixtures";
import { CLS_BUDGET, layoutShifts, recordLayoutShifts } from "./layout-shift";
import { apiError, hang, patchConfig, plainShell, shortTimeouts } from "./route-helpers";
import { checkScreen } from "./screen-checks";

const touch = () => !!test.info().project.use.hasTouch;

async function expectStable(page: Page, label: string) {
  await page.waitForTimeout(300);
  const { total, entries } = await layoutShifts(page);
  expect(total, `layout shifts on ${label}:\n${JSON.stringify(entries, null, 1)}`).toBeLessThan(CLS_BUDGET);
}

async function check(page: Page, label: string) {
  await expectStable(page, label);
  await checkScreen(page, label, touch());
}

/**
 * Clicks "Retry upload" until the link is ready. Bytes of the abandoned attempt may still be
 * reaching the server, which then answers 409 until it notices; the UI says "wait a moment and
 * retry" (never retrying an upload by itself), so the user retries again.
 */
async function retryUntilDone(page: Page) {
  const ready = page.getByRole("heading", { name: "Your link is ready" });
  await expect(async () => {
    if (!(await ready.isVisible())) {
      const retry = page.getByRole("button", { name: "Retry upload" });
      if (await retry.isEnabled().catch(() => false)) await retry.click();
    }
    await expect(ready).toBeVisible({ timeout: 2000 });
  }).toPass({ timeout: 30_000, intervals: [500, 1000, 2000] });
}

test.beforeEach(async ({ page }) => {
  await recordLayoutShifts(page);
});

test.describe("automatic retries (idempotent GETs only)", () => {
  test("a 503 on /api/config is retried and the app loads", async ({ page }) => {
    // Pages from Hush carry the config; a separately hosted UI loads it.
    await plainShell(page);
    let n = 0;
    await page.route("**/api/config", async (route) => {
      if (++n === 1) return apiError(503, "unavailable", { "Retry-After": "1" })(route);
      return route.continue();
    });
    await page.goto(OPEN + "/");
    await expect(page.getByRole("button", { name: "Encrypt and create link" })).toBeVisible();
    expect(n).toBe(2);
    await check(page, "create after a retried config");
  });

  test("a 502/503 on the status lookup is retried; the secret opens normally", async ({ page }) => {
    const s = await createSecret(page, OPEN, { text: "retried status" });
    let n = 0;
    await page.route(`**/api/secrets/${s.id}`, async (route) => {
      n++;
      if (n === 1) return apiError(502)(route);
      if (n === 2) return apiError(503, "unavailable")(route);
      return route.continue();
    });
    await openFresh(page, s.link);
    await page.getByRole("button", { name: "Reveal secret" }).click();
    await expect(page.getByLabel("Secret content")).toHaveText("retried status");
    expect(n).toBe(3);
  });

  test("creating is never retried automatically: a 503 shows a clear message and the form is kept", async ({ page }) => {
    let posts = 0;
    await page.route("**/api/secrets", async (route) => {
      if (route.request().method() !== "POST") return route.continue();
      posts++;
      return apiError(503, "unavailable")(route);
    });
    await page.goto(OPEN + "/");
    await page.getByLabel("Secret", { exact: true }).fill("keep me");
    await page.getByRole("button", { name: "Encrypt and create link" }).click();
    await expect(page.getByRole("alert")).toContainText("temporarily unavailable");
    await page.waitForTimeout(2000);
    expect(posts).toBe(1);
    await expect(page.getByLabel("Secret", { exact: true })).toHaveValue("keep me");
    await expect(page.getByRole("alert")).not.toContainText("raw server English");
    await check(page, "create: 503");
    // Creating again is the user's own, explicit action.
    await page.unroute("**/api/secrets");
    await page.getByRole("button", { name: "Encrypt and create link" }).click();
    await expect(page.getByRole("heading", { name: "Your link is ready" })).toBeVisible();
  });
});

test.describe("error codes", () => {
  test("429 with Retry-After counts down without moving anything", async ({ page }) => {
    await page.route("**/api/secrets", (route) =>
      route.request().method() === "POST" ? apiError(429, "rate_limited", { "Retry-After": "3" })(route) : route.continue(),
    );
    await page.goto(OPEN + "/");
    await page.getByLabel("Secret", { exact: true }).fill("too fast");
    await page.getByRole("button", { name: "Encrypt and create link" }).click();
    const alert = page.getByRole("alert");
    await expect(alert).toContainText("Too many requests");
    await expect(alert.getByText(/Try again in [123] s\./)).toBeVisible();
    await check(page, "create: 429 countdown");
    await expect(alert.getByText("You can try again now.")).toBeVisible({ timeout: 6000 });
    await expectStable(page, "create: 429 countdown finished");
  });

  test("507 storage full", async ({ page }) => {
    await page.route("**/api/secrets", (route) => (route.request().method() === "POST" ? apiError(507)(route) : route.continue()));
    await page.goto(OPEN + "/");
    await page.getByLabel("Secret", { exact: true }).fill("no room");
    await page.getByRole("button", { name: "Encrypt and create link" }).click();
    await expect(page.getByRole("alert")).toContainText("storage is full");
    await check(page, "create: 507");
  });

  test("outcome_unknown on open: the secret may have been opened, and no retry is offered", async ({ page }) => {
    const s = await createSecret(page, OPEN, { text: "uncertain" });
    await page.route(`**/api/secrets/${s.id}/open`, apiError(503, "outcome_unknown"));
    await openFresh(page, s.link);
    await page.getByRole("button", { name: "Reveal secret" }).click();
    await expect(
      page.getByText("The secret may have been opened. If the link no longer works, ask the sender for a new one."),
    ).toBeVisible();
    await expect(page.getByRole("button", { name: "Try again" })).toHaveCount(0);
    await check(page, "open: outcome unknown");
  });
});

test.describe("client deadlines", () => {
  test.setTimeout(120_000);

  test("a hung status lookup ends with 'didn't respond' and a working Try again", async ({ page }) => {
    const s = await createSecret(page, OPEN, { text: "hung status" });
    await patchConfig(page, shortTimeouts);
    await page.route(`**/api/secrets/${s.id}`, hang);
    await openFresh(page, s.link);
    await expect(page.getByText(/didn't respond in time/)).toBeVisible({ timeout: 25_000 });
    await check(page, "open: status timed out");
    await page.unroute(`**/api/secrets/${s.id}`);
    await page.getByRole("button", { name: "Try again" }).click();
    await page.getByRole("button", { name: "Reveal secret" }).click();
    await expect(page.getByLabel("Secret content")).toHaveText("hung status");
  });

  test("a hung open says the secret may have been opened and lets the user try again", async ({ page }) => {
    const s = await createSecret(page, OPEN, { text: "hung open" });
    await patchConfig(page, shortTimeouts);
    await page.route(`**/api/secrets/${s.id}/open`, hang);
    await openFresh(page, s.link);
    await page.getByRole("button", { name: "Reveal secret" }).click();
    await expect(page.getByText(/didn't respond\. The secret may have been opened/)).toBeVisible({ timeout: 25_000 });
    await check(page, "open: timed out");
    await page.unroute(`**/api/secrets/${s.id}/open`);
    await page.getByRole("button", { name: "Try again" }).click();
    await page.getByRole("button", { name: "Reveal secret" }).click();
    await expect(page.getByLabel("Secret content")).toHaveText("hung open");
  });

  test("a stalled upload times out; Retry upload finishes it without encrypting again", async ({ page, browser }) => {
    await patchConfig(page, shortTimeouts);
    await page.route("**/api/secrets/*/file", (route) => (route.request().method() === "PUT" ? hang(route) : route.continue()));
    const data = testBytes(200_000, 7);
    await page.goto(OPEN + "/");
    await page.getByRole("tab", { name: "File" }).click();
    await page.locator('input[type="file"]').setInputFiles({ name: "stall.bin", mimeType: "application/octet-stream", buffer: data });
    await page.getByRole("button", { name: "Encrypt and create link" }).click();
    await expect(page.getByRole("button", { name: "Cancel" })).toBeVisible();
    await expectStable(page, "upload: in progress");
    await expect(page.getByRole("button", { name: "Retry upload" })).toBeVisible({ timeout: 40_000 });
    await expect(page.getByRole("alert")).toContainText(/didn't respond/);
    await check(page, "upload: stalled");
    await page.unroute("**/api/secrets/*/file");
    await retryUntilDone(page);
    const link = await page.getByLabel("Secret link").inputValue();

    const r = await (await browser.newContext({ ...test.info().project.use })).newPage();
    await r.goto(link);
    const dl = r.waitForEvent("download");
    await r.getByRole("button", { name: "Reveal and download" }).click();
    const file = await (await dl).path();
    const { readFileSync } = await import("node:fs");
    expect(Buffer.compare(readFileSync(file!), data)).toBe(0);
    await r.context().close();
  });

  test("an upload can be cancelled; Start over gives the form back", async ({ page }) => {
    await page.route("**/api/secrets/*/file", (route) => (route.request().method() === "PUT" ? hang(route) : route.continue()));
    await page.goto(OPEN + "/");
    await page.getByRole("tab", { name: "File" }).click();
    await page.locator('input[type="file"]').setInputFiles({ name: "cancel.bin", mimeType: "application/octet-stream", buffer: testBytes(100_000, 3) });
    await page.getByRole("button", { name: "Encrypt and create link" }).click();
    await expect(page.getByText("Uploading encrypted file")).toBeVisible();
    await check(page, "upload: in progress with Cancel");
    await page.getByRole("button", { name: "Cancel" }).click();
    await expect(page.getByRole("button", { name: "Retry upload" })).toBeVisible();
    await expect(page.getByRole("alert")).toContainText("Cancelled.");
    await check(page, "upload: cancelled");
    // (Retrying after a cancel is the same path as after a stall, covered above.)
    await page.getByRole("button", { name: "Start over" }).click();
    await expect(page.getByRole("button", { name: "Encrypt and create link" })).toBeEnabled();
    await expect(page.getByRole("button", { name: "Retry upload" })).toHaveCount(0);
  });

  test("a stalled download times out; with nothing received, a one-time file can be retried", async ({ page }) => {
    const data = testBytes(150_000, 9);
    const s = await createSecret(page, OPEN, { file: { name: "slow.bin", mimeType: "application/octet-stream", buffer: data } });
    await patchConfig(page, shortTimeouts);
    await page.route("**/api/secrets/*/file", (route) => (route.request().method() === "GET" ? hang(route) : route.continue()));
    await openFresh(page, s.link);
    await page.getByRole("button", { name: "Reveal and download" }).click();
    await expect(page.getByRole("button", { name: "Cancel" })).toBeVisible();
    await expect(page.getByRole("heading", { name: "The download didn't finish" })).toBeVisible({ timeout: 40_000 });
    await expect(page.locator(".notice-error")).toContainText(/didn't respond.*Nothing was lost/);
    await check(page, "download: stalled");
    await page.unroute("**/api/secrets/*/file");
    const dl = page.waitForEvent("download");
    await page.getByRole("button", { name: "Retry download" }).click();
    await dl;
    await expect(page.getByRole("heading", { name: "Your file is ready" })).toBeVisible();
  });

  test("a download can be cancelled", async ({ page }) => {
    const s = await createSecret(page, OPEN, { multiView: true, file: { name: "c.bin", mimeType: "application/octet-stream", buffer: testBytes(50_000, 2) } });
    await page.route("**/api/secrets/*/file", (route) => (route.request().method() === "GET" ? hang(route) : route.continue()));
    await openFresh(page, s.link);
    await page.getByRole("button", { name: "Reveal and download" }).click();
    await page.getByRole("button", { name: "Cancel" }).click();
    await expect(page.getByRole("heading", { name: "The download didn't finish" })).toBeVisible();
    await expect(page.locator(".notice-error")).toContainText("Cancelled.");
    // Multi-view: the token stays valid, so retrying is offered.
    await page.unroute("**/api/secrets/*/file");
    const dl = page.waitForEvent("download");
    await page.getByRole("button", { name: "Retry download" }).click();
    await dl;
  });
});
