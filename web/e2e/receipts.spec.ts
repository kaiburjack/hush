import { OPEN, createSecret, expect, openFresh, test } from "./fixtures";

test.describe("read receipts", () => {
  test("tracking page follows the secret from pending to opened and destroyed", async ({ page }) => {
    const s = await createSecret(page, OPEN, { text: "tracked" });
    expect(s.trackingLink).toMatch(/\/receipt#[A-Za-z0-9_-]+$/);

    await openFresh(page, s.trackingLink!);
    await expect(page.getByRole("heading", { name: "Secret status" })).toBeVisible();
    await expect(page.getByText(/Waiting|Not opened|Pending/i).first()).toBeVisible();

    await openFresh(page, s.link);
    await page.getByRole("button", { name: "Reveal secret" }).click();
    await expect(page.getByLabel("Secret content")).toHaveText("tracked");

    await openFresh(page, s.trackingLink!);
    await expect(page.getByText("Opened and destroyed").first()).toBeVisible();
    await expect(page.getByRole("button", { name: "Delete secret now" })).toHaveCount(0);
  });

  test("multi-view secret counts views", async ({ page }) => {
    const s = await createSecret(page, OPEN, { text: "counted", multiView: true });
    for (let i = 0; i < 2; i++) {
      await openFresh(page, s.link);
      await page.getByRole("button", { name: "Reveal secret" }).click();
      await expect(page.getByLabel("Secret content")).toHaveText("counted");
    }
    await openFresh(page, s.trackingLink!);
    await expect(page.getByText(/2 views|Opened 2 times|Views\s*2/i).first()).toBeVisible();
  });

  test("deleting from the tracking page revokes the link", async ({ page }) => {
    const s = await createSecret(page, OPEN, { text: "revoke me", multiView: true });
    await openFresh(page, s.trackingLink!);
    await page.getByRole("button", { name: "Delete secret now" }).click();
    await page.getByRole("button", { name: "Keep it" }).click(); // cancel first
    await page.getByRole("button", { name: "Delete secret now" }).click();
    await page.getByRole("button", { name: "Delete secret", exact: true }).click();
    await expect(page.getByText(/Deleted|Revoked/i).first()).toBeVisible();

    await openFresh(page, s.link);
    await expect(page.getByRole("heading", { name: "This secret isn't available" })).toBeVisible();
  });

  test("an invalid tracking link says so", async ({ page }) => {
    await page.goto(`${OPEN}/receipt#not-a-real-token`);
    await expect(page.getByText("No record of this link")).toBeVisible();
  });
});
