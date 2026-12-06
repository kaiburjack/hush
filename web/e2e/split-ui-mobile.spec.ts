/**
 * A separately hosted UI on phones and tablets (phone-320, phone-390, tablet-768): the boot
 * from config.json (runtime theme and custom CSS included) and the main flow shift nothing,
 * and every screen passes the mobile checks (no overflow, 44 px targets, 16 px inputs).
 */
import type { Page } from "@playwright/test";
import { SPLIT_UI, XSITE_UI, createSecret, expect, openFresh, test } from "./fixtures";
import { CLS_BUDGET, layoutShifts, recordLayoutShifts } from "./layout-shift";
import { checkScreen } from "./screen-checks";

async function expectStable(page: Page, label: string) {
  await page.waitForTimeout(400);
  const { total, entries } = await layoutShifts(page);
  console.log(`[cls] ${test.info().project.name} ${label}: ${total.toFixed(4)}`);
  expect(total, `layout shifts on ${label}:\n${JSON.stringify(entries, null, 1)}`).toBeLessThan(CLS_BUDGET);
}

test.beforeEach(async ({ page }) => {
  await recordLayoutShifts(page);
});

test.describe("separately hosted UI on mobile", () => {
  test("boot, create and open a text secret", async ({ page }) => {
    await page.goto(SPLIT_UI + "/");
    await expect(page.getByLabel("Secret", { exact: true })).toBeVisible();
    // The operator's stylesheet (from the API) is in place before the first render.
    expect(await page.locator(".brand-name").evaluate((el) => getComputedStyle(el).letterSpacing)).toBe("3px");
    await expectStable(page, "split: boot");
    await checkScreen(page, "split: create");

    const s = await createSecret(page, SPLIT_UI, { text: "split on a phone" });
    await checkScreen(page, "split: created");
    await openFresh(page, s.link);
    await page.getByRole("button", { name: "Reveal secret" }).tap();
    await expect(page.getByLabel("Secret content")).toHaveText("split on a phone");
    await expectStable(page, "split: revealed");
    await checkScreen(page, "split: revealed");
  });

  test("boot errors: an unlisted origin and a bad config.json", async ({ page }) => {
    for (const [ui, heading] of [
      ["http://localhost:18413", "Can't reach the server"],
      ["http://localhost:18416", "This site isn't set up correctly"],
    ] as const) {
      await page.goto(ui + "/");
      await expect(page.getByRole("heading", { name: heading })).toBeVisible();
      await checkScreen(page, `boot error at ${ui}`);
    }
  });

  test.describe("another site", () => {
    test.use({ ignoreHTTPSErrors: true });
    test("boot shows the sign-in gate without shifting", async ({ page }) => {
      await page.goto(XSITE_UI + "/");
      await expect(page.getByRole("heading", { name: "Sign in to create secrets" })).toBeVisible();
      await expectStable(page, "xsite: boot");
      await checkScreen(page, "xsite: sign-in gate");
    });
  });
});
