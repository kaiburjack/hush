/**
 * Request key management and notes against a real server:
 * - "Replace key pair" stores the new keys before the server learns the new public key, so a
 *   storage failure (simulated quota error) changes nothing and the old link keeps working.
 * - Notes are limited in Unicode code points: exactly max_note_length CJK characters go through.
 */
import type { Browser, Page } from "@playwright/test";
import { OPEN, PARITY, PARITY_LINKS, expect, replyAuth, test, uniqueEmail } from "./fixtures";

/** Makes localStorage refuse writes of request records while window.__quota is set (QuotaExceededError). */
async function quotaSwitch(page: Page) {
  await page.addInitScript(() => {
    const real = Storage.prototype.setItem;
    Storage.prototype.setItem = function (this: Storage, key: string, value: string) {
      if ((window as unknown as { __quota?: boolean }).__quota && key.startsWith("hush:req:")) {
        throw new DOMException("The quota has been exceeded.", "QuotaExceededError");
      }
      return real.call(this, key, value);
    };
  });
}

async function createRequest(page: Page, origin: string, label: string) {
  await page.goto(origin + "/request");
  await page.getByLabel("What do you need?").fill(label);
  await page.getByRole("button", { name: "Create request link" }).click();
  const link = await page.getByLabel("Link to send").inputValue();
  return { link, id: new URL(link).pathname.split("/").pop()! };
}

async function reply(browser: Browser, link: string, text: string) {
  const r = await (await browser.newContext()).newPage();
  await r.goto(link);
  await r.getByLabel("Secret", { exact: true }).fill(text);
  await r.getByRole("button", { name: "Encrypt and send" }).click();
  await expect(r.getByRole("heading", { name: "Sent" })).toBeVisible();
  await r.context().close();
}

test.describe("replace key pair", () => {
  test("a storage quota failure aborts before the server is told; the old link and keys keep working", async ({ page, browser }) => {
    await quotaSwitch(page);
    const { link, id } = await createRequest(page, OPEN, "quota test");
    const stored = () => page.evaluate((k) => localStorage.getItem(k), `hush:req:${id}`);
    const before = await stored();
    const puts: string[] = [];
    page.on("request", (r) => {
      if (r.method() === "PUT" && r.url().includes("/key")) puts.push(r.url());
    });

    await page.goto(OPEN + "/request");
    const row = page.getByRole("listitem", { name: "quota test" });
    await expect(row.getByText("Awaiting secret")).toBeVisible();
    await page.evaluate(() => ((window as unknown as { __quota?: boolean }).__quota = true));
    await row.getByRole("button", { name: "Replace key pair" }).click();
    await row.getByRole("button", { name: "Replace keys" }).click();
    await expect(row.getByText(/couldn't store the new keys/)).toBeVisible();
    expect(puts, "the new public key must not be sent").toEqual([]);
    expect(await stored()).toBe(before);
    // The server still has the old key, and the export carries exactly that record.
    const serverKey = (await (await page.request.get(`${OPEN}/api/requests/${id}`, { headers: await replyAuth(JSON.parse(before!).labelKey) })).json()).publicKey;
    expect(serverKey).toBe(JSON.parse(before!).publicKey);
    await row.getByRole("button", { name: "Export" }).click();
    expect(await row.getByLabel("Export data").inputValue()).toBe(before);
    await page.evaluate(() => ((window as unknown as { __quota?: boolean }).__quota = false));

    // The original link still works end to end.
    await reply(browser, link, "still works");
    await page.goto(OPEN + `/inbox/${id}`);
    await page.getByRole("button", { name: "Reveal reply" }).click();
    await expect(page.getByLabel("Secret content")).toHaveText("still works");
  });

  test("a refused PUT puts the old keys back", async ({ page, browser }) => {
    const { link, id } = await createRequest(page, OPEN, "refused rekey");
    const before = await page.evaluate((k) => localStorage.getItem(k), `hush:req:${id}`);
    await page.route(`**/api/requests/${id}/key`, (r) =>
      r.fulfill({ status: 409, contentType: "application/json", body: JSON.stringify({ error: "closed", code: "conflict" }) }),
    );
    await page.goto(OPEN + "/request");
    const row = page.getByRole("listitem", { name: "refused rekey" });
    await expect(row.getByText("Awaiting secret")).toBeVisible();
    await row.getByRole("button", { name: "Replace key pair" }).click();
    await row.getByRole("button", { name: "Replace keys" }).click();
    await expect(row.getByText(/didn't accept the new key/)).toBeVisible();
    expect(await page.evaluate((k) => localStorage.getItem(k), `hush:req:${id}`)).toBe(before);

    await reply(browser, link, "old keys");
    await page.goto(OPEN + `/inbox/${id}`);
    await page.getByRole("button", { name: "Reveal reply" }).click();
    await expect(page.getByLabel("Secret content")).toHaveText("old keys");
  });
});

test.describe("request labels", () => {
  test("a label of exactly the default limit (100 code points) is accepted and shown to the responder; 101 is blocked", async ({ page, browser }) => {
    const label = "密".repeat(50) + "😀".repeat(50); // 100 code points, 150 UTF-16 units
    await page.goto(OPEN + "/request");
    const box = page.getByLabel("What do you need?");
    await box.fill(label + "x");
    await expect(page.getByText("101 / 100")).toBeVisible();
    await expect(page.getByRole("button", { name: "Create request link" })).toBeDisabled();
    await box.fill(label);
    await expect(page.getByText("100 / 100")).toBeVisible();
    const req = page.waitForRequest((r) => r.url().endsWith("/api/requests") && r.method() === "POST");
    await page.getByRole("button", { name: "Create request link" }).click();
    expect(JSON.stringify((await req).postDataJSON())).not.toContain("密");
    const link = await page.getByLabel("Link to send").inputValue();
    expect(link).toMatch(/#[A-Za-z0-9_-]{43}\.[A-Za-z0-9_-]{43}$/);

    const r = await (await browser.newContext()).newPage();
    await r.goto(link);
    await expect(r.getByText(label)).toBeVisible();
    await r.context().close();
  });
});

test.describe("request notes", () => {
  test("a note of exactly max_note_length CJK characters is accepted end to end", async ({ page, browser }) => {
    // The parity instance sets requests.max_note_length: 200 (code points).
    const MAX = 200;
    const note = "密".repeat(MAX - 2) + "😀😀"; // 200 code points, 202 UTF-16 units
    await page.goto(`${PARITY}/auth/login?next=/request`);
    await page.locator("#email").fill(uniqueEmail("cjk-note"));
    await page.getByRole("button", { name: "Sign in" }).click();
    await page.getByLabel("What do you need?").fill("cjk note");
    const field = page.getByLabel(/^Note/);
    await field.fill(note + "x");
    await expect(page.getByText(`${MAX + 1} / ${MAX}`)).toBeVisible();
    await expect(page.getByRole("button", { name: "Create request link" })).toBeDisabled();
    await field.fill(note);
    await expect(page.getByText(`${MAX} / ${MAX}`)).toBeVisible();
    await page.getByRole("button", { name: "Create request link" }).click();
    const link = (await page.getByLabel("Link to send").inputValue()).replace(PARITY_LINKS, PARITY);

    const r = await (await browser.newContext()).newPage();
    await r.goto(link);
    await expect(r.getByText(note)).toBeVisible();
    await r.context().close();
  });

  test("control characters in a note are refused with a clear message", async ({ page }) => {
    await page.goto(`${PARITY}/auth/login?next=/request`);
    await page.locator("#email").fill(uniqueEmail("ctl-note"));
    await page.getByRole("button", { name: "Sign in" }).click();
    await page.getByLabel("What do you need?").fill("ctl");
    // Set directly, as a script or extension could: Firefox's editor drops control characters from
    // typed and pasted text (fill() too), but the check must hold in every browser.
    await page.getByLabel(/^Note/).evaluate((el: HTMLTextAreaElement) => {
      el.value = "bell\u0007";
      el.dispatchEvent(new Event("input", { bubbles: true }));
    });
    await expect(page.getByRole("alert")).toContainText("control characters");
    await expect(page.getByRole("button", { name: "Create request link" })).toBeDisabled();
    await page.getByLabel(/^Note/).fill("line one\nline two\ttab");
    await expect(page.getByRole("alert")).toHaveCount(0);
    await expect(page.getByRole("button", { name: "Create request link" })).toBeEnabled();
  });
});
