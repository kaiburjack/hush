/**
 * Phones and tablets (projects phone-320, phone-390, tablet-768: touch, mobile viewport, Chrome).
 * Main flows run end to end, and every screen is checked for horizontal overflow, 44 px tap
 * targets, 16 px inputs (no iOS zoom), the viewport meta tag and safe-area padding.
 */
import { OPEN, PARITY, createSecret, expect, openFresh, test, testBytes, uniqueEmail } from "./fixtures";
import { checkScreen } from "./screen-checks";

const LONG_EMAIL = "a.very.long.recipient.address.that.never.wraps.on.its.own@subdomain.example.com";
const LONG_NAME = "Quarterly-financial-report-final-FINAL-v7-reviewed-by-legal-and-approved.pdf";

test.describe("mobile", () => {
  test("viewport meta and safe-area padding", async ({ page }) => {
    await page.goto(OPEN + "/");
    await expect(page.locator('meta[name="viewport"]')).toHaveAttribute("content", /width=device-width.*initial-scale=1.*viewport-fit=cover/);
    const css = await page.evaluate(() =>
      [...document.styleSheets].flatMap((s) => [...s.cssRules].map((r) => r.cssText)).join("\n"),
    );
    for (const side of ["left", "right", "bottom"]) expect(css).toContain(`safe-area-inset-${side}`);
    await checkScreen(page, "create");
  });

  test("navigation is usable at this width", async ({ page }) => {
    await page.goto(OPEN + "/");
    const vw = page.viewportSize()!.width;
    const nav = page.getByRole("navigation", { name: "Main" });
    for (const name of ["Share", /^Requests/, "Receipts", "Help"]) {
      const link = nav.getByRole("link", { name });
      await expect(link).toBeInViewport();
      const box = (await link.boundingBox())!;
      expect(box.x + box.width).toBeLessThanOrEqual(vw);
    }
    await nav.getByRole("link", { name: "Help" }).tap();
    await expect(page.getByRole("heading", { name: /How .* works/ })).toBeVisible();
    await checkScreen(page, "help");
    await nav.getByRole("link", { name: /^Requests/ }).tap();
    await expect(page.getByRole("heading", { name: "Request a secret" })).toBeVisible();
    await checkScreen(page, "request");
    await nav.getByRole("link", { name: "Receipts" }).tap();
    await expect(page.getByRole("heading", { name: "Receipts in this browser" })).toBeVisible();
    await checkScreen(page, "receipts");
  });

  test("text: create, copy by touch, open and reveal", async ({ page, browser }) => {
    await page.context().grantPermissions(["clipboard-read", "clipboard-write"]);
    await page.goto(OPEN + "/");
    const secret = page.getByLabel("Secret", { exact: true });
    await expect(secret).toHaveAttribute("autocomplete", "off");
    await secret.tap();
    await secret.fill("mobile secret");
    await page.getByRole("switch", { name: /Require a password/ }).tap();
    const pw = page.getByLabel("Password", { exact: true });
    await expect(pw).toHaveAttribute("type", "password");
    await expect(pw).toHaveAttribute("autocomplete", "new-password");
    await pw.fill("pw");
    await checkScreen(page, "create (filled)");
    await page.getByRole("button", { name: "Encrypt and create link" }).tap();
    await expect(page.getByRole("heading", { name: "Your link is ready" })).toBeVisible();
    await checkScreen(page, "created");

    const link = await page.getByLabel("Secret link").inputValue();
    await page.getByRole("button", { name: "Copy link" }).tap();
    await expect(page.getByRole("button", { name: "Copied" })).toBeVisible();
    expect(await page.evaluate(() => navigator.clipboard.readText())).toBe(link);

    const r = await (await browser.newContext({ ...test.info().project.use })).newPage();
    await r.goto(link);
    await expect(r.getByRole("button", { name: "Reveal secret" })).toBeVisible();
    await checkScreen(r, "sealed");
    await r.getByLabel("Password", { exact: true }).fill("pw");
    await r.getByRole("button", { name: "Reveal secret" }).tap();
    await expect(r.getByLabel("Secret content")).toHaveText("mobile secret");
    await checkScreen(r, "revealed");
    await r.context().close();
  });

  test("file: the picker opens on tap; long names don't overflow", async ({ page, browser }) => {
    await page.goto(OPEN + "/");
    await page.getByRole("tab", { name: "File" }).tap();
    const chooser = page.waitForEvent("filechooser");
    await page.getByText("Drop a file here or choose one").tap();
    await (await chooser).setFiles({ name: LONG_NAME, mimeType: "application/pdf", buffer: testBytes(20_000) });
    await expect(page.getByText(LONG_NAME)).toBeVisible();
    await checkScreen(page, "file chosen");
    await page.getByRole("button", { name: "Encrypt and create link" }).tap();
    await expect(page.getByRole("heading", { name: "Your link is ready" })).toBeVisible({ timeout: 30_000 });
    const link = await page.getByLabel("Secret link").inputValue();

    const r = await (await browser.newContext({ ...test.info().project.use })).newPage();
    await r.goto(link);
    const dl = r.waitForEvent("download");
    await r.getByRole("button", { name: "Reveal and download" }).tap();
    await dl;
    await expect(r.getByRole("heading", { name: "Your file is ready" })).toBeVisible();
    await checkScreen(r, "file downloaded");
    await r.context().close();
  });

  test("requests: create, respond and read the reply", async ({ page, browser }) => {
    await page.goto(OPEN + "/request");
    await page.getByLabel("What do you need?").fill("the wifi password for the very long conference room name");
    await page.getByRole("button", { name: "Create request link" }).tap();
    const link = await page.getByLabel("Link to send").inputValue();
    await checkScreen(page, "request created");

    const r = await (await browser.newContext({ ...test.info().project.use })).newPage();
    await r.goto(link);
    await r.getByLabel("Secret", { exact: true }).fill("hunter2");
    await checkScreen(r, "respond");
    await r.getByRole("button", { name: "Encrypt and send" }).tap();
    await expect(r.getByRole("heading", { name: "Sent" })).toBeVisible();
    await r.context().close();

    await page.getByRole("link", { name: "Open inbox" }).tap();
    await page.getByRole("button", { name: "Reveal reply" }).tap();
    await expect(page.getByLabel("Secret content")).toHaveText("hunter2");
    await checkScreen(page, "inbox");
    await page.goto(OPEN + "/request");
    await expect(page.getByText("Collected", { exact: true })).toBeVisible();
    await checkScreen(page, "request list");
  });

  test("tracking page and receipts list", async ({ page }) => {
    const s = await createSecret(page, OPEN, { text: "tracked on a phone" });
    await openFresh(page, s.trackingLink!);
    await expect(page.getByRole("button", { name: "Delete secret now" })).toBeVisible();
    await checkScreen(page, "receipt");
    await page.getByRole("button", { name: "Delete secret now" }).tap();
    await expect(page.getByRole("button", { name: "Delete secret" })).toBeFocused();
    await checkScreen(page, "receipt confirm");
  });

  test("a long requester email wraps in headings and ledes (en and de)", async ({ page, browser }) => {
    // The requester's address is the respond page's h1 ("{email} is asking for a secret") and part
    // of the dashboard's lede: one unbreakable token wider than a 320 px screen.
    const requester = uniqueEmail("a-very-long-requester-name-wraps"); // local part ≤ 64 characters
    await page.goto(`${PARITY}/auth/login?next=/request`);
    await page.locator("#email").fill(requester);
    await page.getByRole("button", { name: "Sign in" }).click();
    await page.getByLabel("What do you need?").fill("long email");
    await page.getByRole("button", { name: "Create request link" }).tap();
    const link = (await page.getByLabel("Link to send").inputValue()).replace("127.0.0.1", "localhost");
    await page.goto(PARITY + "/dashboard");
    await expect(page.getByText(requester).first()).toBeVisible();
    await checkScreen(page, "dashboard with a long email");

    for (const locale of ["en-US", "de-DE"]) {
      const r = await (await browser.newContext({ ...test.info().project.use, locale })).newPage();
      await r.goto(link);
      await expect(r.getByRole("heading", { level: 1 })).toContainText(requester);
      await expect(r.getByLabel(locale === "de-DE" ? "Geheimnis" : "Secret", { exact: true })).toBeVisible();
      await checkScreen(r, `respond (${locale}) with a long requester email`);
      await r.context().close();
    }
  });

  test("restricted secret: long recipient email and the code form", async ({ page, browser }) => {
    await page.goto(`${PARITY}/auth/login?next=/`);
    await page.locator("#email").fill(uniqueEmail("m-sender"));
    await page.getByRole("button", { name: "Sign in" }).click();
    await page.getByLabel("Secret", { exact: true }).fill("for one person");
    const rcpt = page.getByLabel(/Restrict to recipient/);
    await expect(rcpt).toHaveAttribute("type", "email");
    await expect(rcpt).toHaveAttribute("inputmode", "email");
    await rcpt.fill(LONG_EMAIL);
    await checkScreen(page, "create restricted");
    await page.getByRole("button", { name: "Encrypt and create link" }).tap();
    await expect(page.getByText(LONG_EMAIL)).toBeVisible();
    await checkScreen(page, "created restricted");
    const link = (await page.getByLabel("Secret link").inputValue()).replace("127.0.0.1", "localhost");

    const r = await (await browser.newContext({ ...test.info().project.use })).newPage();
    await r.goto(link);
    await r.getByText("No account here? Get a code by email").tap();
    const email = r.getByLabel("Your email address");
    await expect(email).toHaveAttribute("type", "email");
    await expect(email).toHaveAttribute("autocomplete", "email");
    await email.fill(LONG_EMAIL);
    await r.getByRole("button", { name: "Email me a code" }).tap();
    const code = r.getByLabel("Code from the email");
    await expect(code).toHaveAttribute("inputmode", "numeric");
    await expect(code).toHaveAttribute("autocomplete", "one-time-code");
    await checkScreen(r, "code form");
    await r.context().close();
  });
});
