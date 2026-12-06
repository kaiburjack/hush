import { OPEN, createSecret, expect, openFresh, test } from "./fixtures";

test.describe("text secrets (anonymous instance)", () => {
  test("one-time secret: reveal once, then it's gone", async ({ page }) => {
    const s = await createSecret(page, OPEN, { text: "correct horse battery staple" });
    expect(s.link).toMatch(/\/s\/[A-Za-z0-9_-]{22}#[A-Za-z0-9_-]{43}$/);
    await expect(page.getByText(/It opens once, then it's deleted/)).toBeVisible();

    await openFresh(page, s.link);
    await expect(page.getByRole("heading", { name: "An encrypted secret is waiting for you" })).toBeVisible();
    await expect(page.getByText("One time only")).toBeVisible();
    await page.getByRole("button", { name: "Reveal secret" }).click();
    await expect(page.getByLabel("Secret content")).toHaveText("correct horse battery staple");

    await openFresh(page, s.link);
    await expect(page.getByRole("heading", { name: "This secret isn't available" })).toBeVisible();
  });

  test("loading the link (e.g. a chat link preview) does not burn it", async ({ page, request }) => {
    const s = await createSecret(page, OPEN, { text: "preview-safe" });
    // A crawler fetching the page and even the status endpoint must not consume it.
    expect((await request.get(s.link)).status()).toBe(200);
    expect((await request.get(`${OPEN}/api/secrets/${s.id}`)).status()).toBe(200);
    await openFresh(page, s.link);
    await openFresh(page, s.link);
    await page.getByRole("button", { name: "Reveal secret" }).click();
    await expect(page.getByLabel("Secret content")).toHaveText("preview-safe");
  });

  test("multi-view secret can be opened repeatedly", async ({ page }) => {
    const s = await createSecret(page, OPEN, { text: "shared team note", multiView: true });
    await expect(page.getByText(/Anyone with the link can open it until/)).toBeVisible();
    for (let i = 0; i < 3; i++) {
      await openFresh(page, s.link);
      await expect(page.getByText("Until it expires")).toBeVisible();
      await page.getByRole("button", { name: "Reveal secret" }).click();
      await expect(page.getByLabel("Secret content")).toHaveText("shared team note");
    }
  });

  test("password: a wrong password can be retried without burning the one-time secret", async ({ page }) => {
    const s = await createSecret(page, OPEN, { text: "behind a password", password: "open sesame" });
    await expect(page.getByText(/give the recipient the password too/)).toBeVisible();

    await openFresh(page, s.link);
    const pw = page.getByLabel("Password", { exact: true });
    await expect(pw).toBeVisible();
    await expect(page.getByRole("button", { name: "Reveal secret" })).toBeDisabled();
    await pw.fill("wrong");
    await page.getByRole("button", { name: "Reveal secret" }).click();
    await expect(page.getByRole("alert")).toContainText("That password isn't right");
    // The ciphertext is already deleted on the server; the retry happens locally.
    await expect(page.getByText(/held only in this tab/)).toBeVisible();
    await pw.fill("open sesame");
    await page.getByRole("button", { name: "Try again" }).click();
    await expect(page.getByLabel("Secret content")).toHaveText("behind a password");
  });

  test("key shared separately: link alone shows a key prompt", async ({ page }) => {
    const s = await createSecret(page, OPEN, { text: "two-part secret", separateKey: true });
    expect(s.link).not.toContain("#");
    expect(s.key).toMatch(/^[A-Za-z0-9_-]{43}$/);

    await openFresh(page, s.link);
    const keyInput = page.getByLabel("Decryption key");
    await keyInput.fill("too-short");
    await expect(page.getByText(/doesn't look like a complete key/)).toBeVisible();
    await expect(page.getByRole("button", { name: "Reveal secret" })).toBeDisabled();
    // Pasting the whole "link#key" form is accepted too.
    await keyInput.fill(`${s.link}#${s.key}`);
    await page.getByRole("button", { name: "Reveal secret" }).click();
    await expect(page.getByLabel("Secret content")).toHaveText("two-part secret");
  });

  test("a wrong key in the link is reported and the secret is not readable", async ({ page }) => {
    const s = await createSecret(page, OPEN, { text: "x", multiView: true });
    const wrong = s.link.replace(/#.*/, "#" + "A".repeat(43));
    await openFresh(page, wrong);
    await page.getByRole("button", { name: "Reveal secret" }).click();
    await expect(page.getByRole("alert")).toContainText("doesn't match this secret");
  });

  test("hide/show masks the revealed secret, copy puts it on the clipboard", async ({ page, context }) => {
    await context.grantPermissions(["clipboard-read", "clipboard-write"], { origin: OPEN });
    const s = await createSecret(page, OPEN, { text: "mask me" });
    await openFresh(page, s.link);
    await page.getByRole("button", { name: "Reveal secret" }).click();
    const content = page.getByLabel("Secret content");
    await expect(content).toHaveText("mask me");
    // Let the reveal animation finish, then hide: the blur must actually apply.
    await page.waitForTimeout(700);
    await page.getByRole("button", { name: "Hide" }).click();
    await expect(content).toHaveClass(/is-masked/);
    await expect.poll(() => content.evaluate((el) => getComputedStyle(el).filter)).toContain("blur");
    await page.getByRole("button", { name: "Show" }).click();
    await expect(content).not.toHaveClass(/is-masked/);

    await page.getByRole("button", { name: "Copy" }).click();
    expect(await page.evaluate(() => navigator.clipboard.readText())).toBe("mask me");
  });

  test("create page copy button copies the link", async ({ page, context }) => {
    await context.grantPermissions(["clipboard-read", "clipboard-write"], { origin: OPEN });
    const s = await createSecret(page, OPEN, { text: "copy link" });
    await page.getByRole("button", { name: "Copy link" }).click();
    expect(await page.evaluate(() => navigator.clipboard.readText())).toBe(s.link);
  });

  test("custom expiry is accepted and shown on the link page", async ({ page }) => {
    await page.goto(OPEN + "/");
    await page.getByLabel("Secret", { exact: true }).fill("custom expiry");
    await page.getByLabel("Delete after", { exact: true }).selectOption("custom");
    await page.getByLabel("Custom duration amount").fill("3");
    await page.getByLabel("Custom duration unit").selectOption({ label: "hours" });
    await page.getByRole("button", { name: "Encrypt and create link" }).click();
    await expect(page.getByText(/deleted 3 hours from now/)).toBeVisible();
  });

  test("unknown and malformed links show 'not available'", async ({ page }) => {
    await page.goto(`${OPEN}/s/AAAAAAAAAAAAAAAAAAAAAA#${"B".repeat(43)}`);
    await expect(page.getByRole("heading", { name: "This secret isn't available" })).toBeVisible();
    await page.goto(`${OPEN}/no/such/page`);
    await expect(page.getByRole("heading", { name: /not found|doesn't exist|nothing here/i })).toBeVisible();
  });
});
