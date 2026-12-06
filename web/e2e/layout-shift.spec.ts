/**
 * Zero layout shift: every page and main flow is checked for layout shifts that weren't caused by
 * the user's own input (CLS rules), on desktop and on the phone/tablet projects. Everything that
 * loads asynchronously must have its space reserved.
 */
import type { Page } from "@playwright/test";
import { OPEN, PARITY, SSO, createSecret, expect, login, openFresh, test, testBytes, uniqueEmail } from "./fixtures";
import { CLS_BUDGET, layoutShifts, recordLayoutShifts, resetLayoutShifts } from "./layout-shift";

async function expectStable(page: Page, label: string) {
  // Give late async work (status lookups, decryption, polling) time to land.
  await page.waitForTimeout(400);
  const { total, entries } = await layoutShifts(page);
  console.log(`[cls] ${test.info().project.name} ${label}: ${total.toFixed(4)}`);
  expect(total, `layout shifts on ${label}:\n${JSON.stringify(entries, null, 1)}`).toBeLessThan(CLS_BUDGET);
}

test.beforeEach(async ({ page }) => {
  await recordLayoutShifts(page);
});

test.describe("no layout shifts", () => {
  test("create page and the text flow", async ({ page }) => {
    await page.goto(OPEN + "/");
    await expect(page.getByRole("button", { name: "Encrypt and create link" })).toBeVisible();
    await expectStable(page, "create: load");
    await page.getByLabel("Secret", { exact: true }).fill("no shifts please");
    await page.getByRole("switch", { name: /Require a password/ }).check();
    await page.getByLabel("Password", { exact: true }).fill("pw");
    await page.getByRole("button", { name: "Encrypt and create link" }).click();
    await expect(page.getByRole("heading", { name: "Your link is ready" })).toBeVisible({ timeout: 30_000 });
    await expectStable(page, "create: result");
  });

  test("open page: sealed, wrong password, revealed", async ({ page }) => {
    const s = await createSecret(page, OPEN, { text: "stable reveal", password: "right" });
    await openFresh(page, s.link);
    await expect(page.getByRole("button", { name: "Reveal secret" })).toBeVisible();
    await expectStable(page, "open: sealed");
    await page.getByLabel("Password", { exact: true }).fill("wrong");
    await page.getByRole("button", { name: "Reveal secret" }).click();
    await expect(page.getByRole("alert")).toContainText("isn't right");
    await expectStable(page, "open: wrong password");
    await page.getByLabel("Password", { exact: true }).fill("right");
    await page.getByRole("button", { name: "Try again" }).click();
    await expect(page.getByLabel("Secret content")).toHaveText("stable reveal");
    await expectStable(page, "open: revealed");
    await openFresh(page, s.link);
    await expect(page.getByRole("heading", { name: "This secret isn't available" })).toBeVisible();
    await expectStable(page, "open: gone");
  });

  test("file: create and download", async ({ page }) => {
    const s = await createSecret(page, OPEN, { file: { name: "a-rather-long-file-name-for-layout.bin", mimeType: "application/octet-stream", buffer: testBytes(300_000) } });
    await expectStable(page, "file: created");
    await openFresh(page, s.link);
    await expect(page.getByRole("button", { name: "Reveal and download" })).toBeVisible();
    await expectStable(page, "file: sealed");
    const dl = page.waitForEvent("download");
    await page.getByRole("button", { name: "Reveal and download" }).click();
    await dl;
    await expect(page.getByRole("heading", { name: "Your file is ready" })).toBeVisible();
    await expectStable(page, "file: downloaded");
  });

  test("requests: create, respond, inbox, list", async ({ page, browser }) => {
    await page.goto(OPEN + "/request");
    await expect(page.getByRole("button", { name: "Create request link" })).toBeVisible();
    await expectStable(page, "request: load");
    await page.getByLabel("What do you need?").fill("layout test");
    await page.getByRole("button", { name: "Create request link" }).click();
    const link = await page.getByLabel("Link to send").inputValue();
    await expectStable(page, "request: created");

    const other = await (await browser.newContext({ ...test.info().project.use })).newPage();
    await recordLayoutShifts(other);
    await other.goto(link);
    await expect(other.getByRole("button", { name: "Encrypt and send" })).toBeVisible();
    await expect(other.getByText("layout test")).toBeVisible();
    await expectStable(other, "respond: load");
    await other.getByLabel("Secret", { exact: true }).fill("the reply");
    await other.getByRole("button", { name: "Encrypt and send" }).click();
    await expect(other.getByRole("heading", { name: "Sent" })).toBeVisible();
    await expectStable(other, "respond: sent");
    await other.context().close();

    await page.goto(OPEN + "/request");
    await expect(page.getByText("Secret provided")).toBeVisible();
    await expectStable(page, "request: list with status");
    await page.getByRole("link", { name: "Open inbox" }).first().click();
    await page.getByRole("button", { name: "Reveal reply" }).click();
    await expect(page.getByLabel("Secret content")).toHaveText("the reply", { timeout: 20_000 });
    await expectStable(page, "inbox: reply");
  });

  test("receipts: tracking page and list", async ({ page }) => {
    const s = await createSecret(page, OPEN, { text: "tracked" });
    await openFresh(page, s.trackingLink!);
    await expect(page.getByText("Not opened yet").first()).toBeVisible();
    await expectStable(page, "receipt: load");
    await openFresh(page, OPEN + "/receipts");
    await expect(page.getByRole("link", { name: "Open tracking page" }).first()).toBeVisible();
    await expect(page.locator(".pill-pending").first()).toBeVisible();
    await expectStable(page, "receipts: list");
  });

  test("static pages: help and not found", async ({ page }) => {
    await page.goto(OPEN + "/help");
    await expect(page.getByRole("heading", { name: /How .* works/ })).toBeVisible();
    await expectStable(page, "help");
    await page.goto(OPEN + "/no/such/page");
    await expect(page.getByRole("heading", { level: 1 })).toBeVisible();
    await expectStable(page, "not found");
  });

  test("dashboard after sign-in", async ({ page }) => {
    await login(page, uniqueEmail("cls"));
    await createSecret(page, SSO, { text: "for the dashboard" });
    await page.goto(SSO + "/dashboard");
    await expect(page.getByRole("button", { name: "Delete" }).first()).toBeVisible();
    await expectStable(page, "dashboard");
  });

  test("restricted secret: sign-in gate", async ({ page, browser }) => {
    await page.goto(`${PARITY}/auth/login?next=/`);
    await page.locator("#email").fill(uniqueEmail("cls-sender"));
    await page.getByRole("button", { name: "Sign in" }).click();
    await page.getByLabel("Secret", { exact: true }).fill("restricted layout");
    await page.getByLabel(/Restrict to recipient/).fill(uniqueEmail("cls-rcpt"));
    await page.getByRole("button", { name: "Encrypt and create link" }).click();
    const link = (await page.getByLabel("Secret link").inputValue()).replace("127.0.0.1", "localhost");
    await resetLayoutShifts(page);

    const r = await (await browser.newContext({ ...test.info().project.use })).newPage();
    await recordLayoutShifts(r);
    await r.goto(link);
    await expect(r.getByRole("heading", { name: "This secret is for a specific person" })).toBeVisible();
    await expectStable(r, "restricted: gate");
    await r.context().close();
  });
});
