/**
 * Form validation, expiry choices, keyboard-only use and accessibility smoke tests.
 */
import AxeBuilder from "@axe-core/playwright";
import type { Page } from "@playwright/test";
import { BRANDED, OPEN, SMALL, SSO, createSecret, expect, login, test, uniqueEmail, allowClipboard } from "./fixtures";

const validEnvelope = "AQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";

async function axe(page: Page, label: string) {
  // Let entrance animations (e.g. the reveal fade-in) finish so contrast is measured at rest.
  await page.waitForFunction(() => document.getAnimations().every((a) => a.playState !== "running"));
  // Chrome only: Playwright's Firefox build crashes (content process, signal 11) in several axe
  // rules on these pages (label, aria-allowed-attr, nested-interactive, …), with the React build
  // too. Firefox still gets the structural checks.
  if (page.context().browser()?.browserType().name() === "firefox") return;
  const results = await new AxeBuilder({ page }).withTags(["wcag2a", "wcag2aa", "wcag21a", "wcag21aa"]).analyze();
  const summary = results.violations.map((v) => `${v.id} (${v.impact}): ${v.nodes.map((n) => n.target.join(" ")).join(", ")}`);
  expect(summary, `axe violations on ${label}`).toEqual([]);
}

/** Every form control has an accessible name, and ids are unique. */
async function structural(page: Page, label: string) {
  const problems = await page.evaluate(() => {
    const out: string[] = [];
    const ids = new Map<string, number>();
    for (const el of Array.from(document.querySelectorAll("[id]"))) ids.set(el.id, (ids.get(el.id) ?? 0) + 1);
    for (const [id, n] of ids) if (n > 1) out.push(`duplicate id #${id}`);
    for (const el of Array.from(document.querySelectorAll<HTMLElement>("input, textarea, select, button"))) {
      if ((el as HTMLInputElement).type === "hidden") continue;
      const labelled =
        el.getAttribute("aria-label") ||
        el.getAttribute("aria-labelledby") ||
        (el.id && document.querySelector(`label[for="${CSS.escape(el.id)}"]`)) ||
        el.closest("label") ||
        (el.tagName === "BUTTON" && el.textContent?.trim());
      if (!labelled) out.push(`unlabelled ${el.tagName.toLowerCase()}${el.id ? "#" + el.id : ""}.${el.className}`);
    }
    if (!document.querySelector("h1")) out.push("no h1");
    if (!document.documentElement.lang) out.push("no lang attribute");
    if (!document.querySelector("main")) out.push("no main landmark");
    return out;
  });
  expect(problems, `structure of ${label}`).toEqual([]);
}

test.describe("create form validation", () => {
  test("the create button stays disabled until there is something to share", async ({ page }) => {
    await page.goto(OPEN + "/");
    const create = page.getByRole("button", { name: "Encrypt and create link" });
    await expect(create).toBeDisabled();
    await page.getByLabel("Secret", { exact: true }).fill("x");
    await expect(create).toBeEnabled();
    await page.getByLabel("Secret", { exact: true }).fill("");
    await expect(create).toBeDisabled();
    // File tab without a file.
    await page.getByRole("tab", { name: "File" }).click();
    await expect(create).toBeDisabled();
    await page.locator('input[type="file"]').setInputFiles({ name: "a.txt", mimeType: "text/plain", buffer: Buffer.from("a") });
    await expect(create).toBeEnabled();
    await page.getByRole("button", { name: "Remove" }).click();
    await expect(create).toBeDisabled();
    // Back to text keeps what was typed earlier? It was cleared, so still disabled.
    await page.getByRole("tab", { name: "Text" }).click();
    await expect(create).toBeDisabled();
  });

  test("a password must be entered once 'Require a password' is on", async ({ page }) => {
    await page.goto(OPEN + "/");
    await page.getByLabel("Secret", { exact: true }).fill("needs pw");
    await page.getByRole("switch", { name: /Require a password/ }).check();
    const create = page.getByRole("button", { name: "Encrypt and create link" });
    await expect(create).toBeDisabled();
    await expect(page.getByLabel("Password", { exact: true })).toBeFocused();
    await page.getByLabel("Password", { exact: true }).fill("p");
    await expect(create).toBeEnabled();
    // Show/hide the password.
    const show = page.getByRole("button", { name: "Show" });
    await show.click();
    await expect(page.getByLabel("Password", { exact: true })).toHaveAttribute("type", "text");
    await page.getByRole("button", { name: "Hide" }).click();
    await expect(page.getByLabel("Password", { exact: true })).toHaveAttribute("type", "password");
    // Switching password off again re-enables creation without one.
    await page.getByRole("switch", { name: /Require a password/ }).uncheck();
    await expect(page.getByLabel("Password", { exact: true })).toHaveCount(0);
    await expect(create).toBeEnabled();
  });

  test("text too large for the server is refused in the form", async ({ page }) => {
    await page.goto(OPEN + "/");
    const cfg = await (await page.request.get(OPEN + "/api/config")).json();
    await page.getByLabel("Secret", { exact: true }).fill("x".repeat(cfg.limits.maxSecretBytes));
    await expect(page.getByRole("alert")).toContainText("share it as a file instead");
    await expect(page.getByRole("button", { name: "Encrypt and create link" })).toBeDisabled();
    await expect(page.getByLabel("Secret", { exact: true })).toHaveAttribute("aria-invalid", "true");
  });

  test("signed-out creators get the smaller anonymous text limit, in the form and the API", async ({ page, request }) => {
    const cfg = await (await request.get(OPEN + "/api/config")).json();
    // OPEN has no accounts: everyone is anonymous (limits.max_secret_bytes_anonymous, default 64 KiB).
    expect(cfg.limits.maxSecretBytes).toBe(64 * 1024);
    expect(cfg.limits.maxSecretBytesSignedIn).toBe(1024 * 1024);
    await page.goto(OPEN + "/");
    const secret = page.getByLabel("Secret", { exact: true });
    await secret.fill("x".repeat(64 * 1024));
    await expect(page.getByRole("alert")).toContainText("share it as a file instead");
    await expect(page.getByRole("alert")).not.toContainText("Sign in"); // no accounts on this server
    await secret.fill("x".repeat(60 * 1024));
    await expect(page.getByRole("alert")).toHaveCount(0);
    await expect(page.getByRole("button", { name: "Encrypt and create link" })).toBeEnabled();
    const post = (ciphertext: string) =>
      request.post(`${OPEN}/api/secrets`, {
        headers: { "X-Hush-Client": "1" },
        data: { ciphertext, expiresIn: 3600, oneTime: true, passwordProtected: false, hasFile: false, fileSize: 0 },
      });
    expect((await post("AQAA" + "A".repeat(80_000))).status()).toBe(201); // ~60 KB envelope
    const big = await post("AQAA" + "A".repeat(90_000)); // ~67 KB envelope: over 64 KiB
    expect(big.status()).toBe(413);
    expect((await big.json()).code).toBe("too_large");
  });

  test("the API enforces the limits the form shows", async ({ request }) => {
    const post = (data: object, origin = OPEN) => request.post(`${origin}/api/secrets`, { headers: { "X-Hush-Client": "1" }, data });
    const base = { ciphertext: validEnvelope, oneTime: true, passwordProtected: false, hasFile: false, fileSize: 0 };
    expect((await post({ ...base, expiresIn: 59 })).status()).toBe(400); // below a minute
    expect((await post({ ...base, expiresIn: 31 * 86400 })).status()).toBe(400); // above max
    expect((await post({ ...base, expiresIn: 3 * 86400 + 7 })).status()).toBe(201); // custom allowed on OPEN
    expect((await post({ ...base, expiresIn: 7200 }, SMALL)).status()).toBe(400); // only presets on SMALL
    expect((await post({ ...base, expiresIn: 3600, ciphertext: "AQ" })).status()).toBe(400); // too short
    expect((await post({ ...base, expiresIn: 3600, passwordProtected: true })).status()).toBe(400); // flag mismatch
    expect((await post({ ...base, expiresIn: 3600, extra: 1 })).status()).toBe(400); // unknown field
    expect((await post({ ...base, expiresIn: 3600, hasFile: true, fileSize: 2 * 1024 * 1024 }, SMALL)).status()).toBe(413);
    expect((await post({ ...base, expiresIn: 3600, ciphertext: "AQAA" + "A".repeat(8000) }, SMALL)).status()).toBe(413); // > max_secret_bytes
  });
});

test.describe("expiry choices", () => {
  test("each preset is offered, the default is preselected, and the choice is sent", async ({ page }) => {
    await page.goto(OPEN + "/");
    const cfg = await (await page.request.get(OPEN + "/api/config")).json();
    const select = page.getByLabel("Delete after", { exact: true });
    // Read in the page: Playwright's Firefox build crashes on this label-scoped locator's texts.
    const options = await select.evaluate((s: HTMLSelectElement) => [...s.options].map((o) => o.text));
    expect(options).toEqual(["1 hour", "1 day", "1 week", "Custom…"]);
    await expect(select).toHaveValue(String(cfg.limits.defaultExpiry));

    for (const [label, seconds] of [["1 hour", 3600], ["1 week", 604800]] as const) {
      await page.goto(OPEN + "/");
      await page.getByLabel("Secret", { exact: true }).fill("expiry " + label);
      await page.getByLabel("Delete after", { exact: true }).selectOption({ label });
      const req = page.waitForRequest((r) => r.url().endsWith("/api/secrets") && r.method() === "POST");
      await page.getByRole("button", { name: "Encrypt and create link" }).click();
      expect((await req).postDataJSON().expiresIn).toBe(seconds);
      await expect(page.getByText(`deleted ${label} from now`)).toBeVisible();
    }
  });

  test("a custom duration beyond the maximum is capped, not sent", async ({ page }) => {
    await page.goto(OPEN + "/");
    await page.getByLabel("Secret", { exact: true }).fill("capped");
    await page.getByLabel("Delete after", { exact: true }).selectOption("custom");
    await page.getByLabel("Custom duration amount").fill("400");
    await page.getByLabel("Custom duration unit").selectOption({ label: "days" });
    await expect(page.getByText("Capped at 30 days")).toBeVisible();
    const req = page.waitForRequest((r) => r.url().endsWith("/api/secrets") && r.method() === "POST");
    await page.getByRole("button", { name: "Encrypt and create link" }).click();
    expect((await req).postDataJSON().expiresIn).toBe(30 * 86400);
    await expect(page.getByRole("heading", { name: "Your link is ready" })).toBeVisible();
  });

  test("the custom amount can be cleared and retyped", async ({ page }) => {
    await page.goto(OPEN + "/");
    await page.getByLabel("Delete after", { exact: true }).selectOption("custom");
    const amount = page.getByLabel("Custom duration amount");
    await amount.press("End");
    await amount.press("Backspace");
    await expect(amount).toHaveValue("");
    await amount.pressSequentially("5");
    await expect(amount).toHaveValue("5");
    await expect(page.getByText("= 5 hours")).toBeVisible();
  });

  test("instances without custom expiry only offer their presets", async ({ page }) => {
    await page.goto(SMALL + "/");
    const options = await page.getByLabel("Delete after", { exact: true }).locator("option").allTextContents();
    expect(options).toEqual(["1 hour", "1 day"]);
  });

  test("text over a small server limit is refused in the form, and the UI explains the limit", async ({ page }) => {
    await page.goto(SMALL + "/");
    const secret = page.getByLabel("Secret", { exact: true });
    const create = page.getByRole("button", { name: "Encrypt and create link" });
    // 4096 bytes of envelope: 77 go to header, salt, IV, tag and JSON wrapping, 4019 to the text.
    await secret.fill("x".repeat(4020));
    await expect(page.getByRole("alert")).toContainText("This text is 3.9 KB. The limit is 3.9 KB");
    await expect(create).toBeDisabled();
    // Escapes count as sent: 2010 quotes are 4020 bytes of JSON.
    await secret.fill('"'.repeat(2010));
    await expect(page.getByRole("alert")).toContainText("share it as a file instead");
    await expect(create).toBeDisabled();
  });

  for (const [what, text] of [
    ["plain text", "x".repeat(4019)],
    ["text full of escapes (newlines, quotes, backslashes, control characters)", "\n\"\\".repeat(668) + "\u0001xxxxx"],
  ] as const) {
    test(`${what} exactly at the limit is accepted by the form and the server, with a password`, async ({ page }) => {
      expect(JSON.stringify(text).length - 2).toBe(4019);
      await page.goto(SMALL + "/");
      await page.getByLabel("Secret", { exact: true }).fill(text);
      await page.getByRole("switch", { name: /Require a password/ }).check();
      await page.getByLabel("Password", { exact: true }).fill("pw");
      await expect(page.getByRole("alert")).toHaveCount(0);
      await page.getByRole("button", { name: "Encrypt and create link" }).click();
      await expect(page.getByRole("heading", { name: "Your link is ready" })).toBeVisible({ timeout: 30_000 });
    });
  }
});

test.describe("keyboard-only use", () => {
  test("create, copy and open a secret without a mouse", async ({ browser }) => {
    const ctx = await browser.newContext();
    await allowClipboard(ctx);
    const page = await ctx.newPage();
    await page.goto(OPEN + "/");
    // Skip link or first focusable, then reach the textarea by tabbing.
    for (let i = 0; i < 15 && !(await page.getByLabel("Secret", { exact: true }).evaluate((el) => el === document.activeElement)); i++) {
      await page.keyboard.press("Tab");
    }
    await expect(page.getByLabel("Secret", { exact: true })).toBeFocused();
    await page.keyboard.type("typed with the keyboard");
    // Toggle "multi-view" with Space.
    for (let i = 0; i < 10 && !(await page.getByRole("switch", { name: /Delete after the first view/ }).evaluate((el) => el === document.activeElement)); i++) {
      await page.keyboard.press("Tab");
    }
    await page.keyboard.press("Space");
    await expect(page.getByRole("switch", { name: /Delete after the first view/ })).not.toBeChecked();
    // Tab to the submit button and press Enter.
    for (let i = 0; i < 10 && !(await page.getByRole("button", { name: "Encrypt and create link" }).evaluate((el) => el === document.activeElement)); i++) {
      await page.keyboard.press("Tab");
    }
    await expect(page.getByRole("button", { name: "Encrypt and create link" })).toBeFocused();
    await page.keyboard.press("Enter");
    await expect(page.getByRole("heading", { name: "Your link is ready" })).toBeVisible();

    // Copy via keyboard.
    const copy = page.getByRole("button", { name: "Copy link" });
    await copy.focus();
    await page.keyboard.press("Enter");
    const link = await page.evaluate(() => navigator.clipboard.readText());
    expect(link).toBe(await page.getByLabel("Secret link").inputValue());

    // Open it and reveal with the keyboard.
    await page.goto("about:blank");
    await page.goto(link);
    const reveal = page.getByRole("button", { name: "Reveal secret" });
    await expect(reveal).toBeVisible();
    for (let i = 0; i < 15 && !(await reveal.evaluate((el) => el === document.activeElement)); i++) await page.keyboard.press("Tab");
    await expect(reveal).toBeFocused();
    await page.keyboard.press("Enter");
    await expect(page.getByLabel("Secret content")).toHaveText("typed with the keyboard");
    // The revealed text is focusable (tabindex) so screen-reader/keyboard users can reach it.
    await expect(page.getByLabel("Secret content")).toHaveAttribute("tabindex", "0");
    await ctx.close();
  });

  test("the password field is focused and Enter submits", async ({ page, browser }) => {
    const s = await createSecret(page, OPEN, { text: "enter submits", password: "kb" });
    const r = await (await browser.newContext()).newPage();
    await r.goto(s.link);
    await expect(r.getByLabel("Password", { exact: true })).toBeFocused();
    await r.keyboard.type("kb");
    await r.keyboard.press("Enter");
    await expect(r.getByLabel("Secret content")).toHaveText("enter submits");
    await r.context().close();
  });
});

test.describe("accessibility smoke", () => {
  test("anonymous pages pass axe and structural checks", async ({ page, browser }) => {
    const pages: [string, () => Promise<void>][] = [
      ["create", async () => {
        await page.goto(OPEN + "/");
        await expect(page.getByLabel("Secret", { exact: true })).toBeVisible();
      }],
      ["create (file tab)", async () => {
        await page.goto(OPEN + "/");
        await page.getByRole("tab", { name: "File" }).click();
      }],
      ["create (all options)", async () => {
        await page.goto(OPEN + "/");
        await page.getByRole("switch", { name: /Require a password/ }).check();
        await page.getByLabel("Delete after", { exact: true }).selectOption("custom");
      }],
      ["request", async () => {
        await page.goto(OPEN + "/request");
        await expect(page.getByLabel("What do you need?")).toBeVisible();
      }],
      ["not found", async () => {
        await page.goto(OPEN + "/no/such/page");
      }],
      ["unknown secret", async () => {
        await page.goto(OPEN + "/s/AAAAAAAAAAAAAAAAAAAAAA");
        await expect(page.getByRole("heading", { name: "This secret isn't available" })).toBeVisible();
      }],
      ["invalid receipt", async () => {
        await page.goto(OPEN + "/receipt#nope");
        await expect(page.getByText("No record of this link")).toBeVisible();
      }],
    ];
    for (const [label, go] of pages) {
      await go();
      await page.waitForLoadState("networkidle");
      await structural(page, label);
      await axe(page, label);
    }

    // Created, sealed, revealed and receipt states of a real secret.
    const s = await createSecret(page, OPEN, { text: "a11y", password: "pw", separateKey: true });
    await structural(page, "created");
    await axe(page, "created");
    const r = await (await browser.newContext()).newPage();
    await r.goto(s.link);
    await expect(r.getByLabel("Decryption key")).toBeVisible();
    await structural(r, "sealed");
    await axe(r, "sealed");
    await r.getByLabel("Decryption key").fill(s.key!);
    await r.getByLabel("Password", { exact: true }).fill("wrong");
    await r.getByRole("button", { name: "Reveal secret" }).click();
    await expect(r.getByRole("alert")).toBeVisible();
    await axe(r, "wrong password");
    await r.getByLabel("Password", { exact: true }).fill("pw");
    await r.getByRole("button", { name: "Try again" }).click();
    await expect(r.getByLabel("Secret content")).toBeVisible();
    await structural(r, "revealed");
    await axe(r, "revealed");
    await r.context().close();
  });

  test("request responder and inbox pages pass axe", async ({ page, browser }) => {
    await page.goto(OPEN + "/request");
    await page.getByLabel("What do you need?").fill("a11y request");
    await page.getByRole("button", { name: "Create request link" }).click();
    const link = await page.getByLabel("Link to send").inputValue();
    await structural(page, "request created");
    await axe(page, "request created");
    await page.getByRole("button", { name: "Export key" }).click();
    await axe(page, "export panel");

    const r1 = await (await browser.newContext()).newPage();
    await r1.goto(link);
    await expect(r1.getByText("a11y request")).toBeVisible();
    await structural(r1, "respond");
    await axe(r1, "respond");
    await r1.context().close();
    // A fresh browser (no per-tab copy of the fragment) opening the link without its fragment.
    const r2 = await (await browser.newContext()).newPage();
    await r2.goto(new URL(link).origin + new URL(link).pathname);
    await expect(r2.getByText("Can't verify this request link")).toBeVisible();
    await axe(r2, "respond without fingerprint");
    const r = r2;
    await r.goto(page.url().replace(/\/request.*$/, "") + "/inbox/" + new URL(link).pathname.split("/").pop());
    await expect(r.getByRole("heading", { name: "Inbox key missing" })).toBeVisible();
    await structural(r, "inbox without key");
    await axe(r, "inbox without key");
    await r.context().close();

    await page.getByRole("link", { name: "Open inbox" }).click();
    await expect(page.getByRole("heading", { name: "No reply yet" })).toBeVisible();
    await structural(page, "inbox");
    await axe(page, "inbox");
  });

  test("signed-in pages and the dark branded theme pass axe", async ({ page }) => {
    await page.goto(SSO + "/");
    await expect(page.getByRole("heading", { name: "Sign in to create secrets" })).toBeVisible();
    await axe(page, "sign-in prompt");
    await login(page, uniqueEmail("a11y"));
    await createSecret(page, SSO, { text: "dash a11y" });
    await page.goto(SSO + "/dashboard");
    await expect(page.getByRole("heading", { name: "My links" })).toBeVisible();
    await structural(page, "dashboard");
    await axe(page, "dashboard");

    await page.goto(BRANDED + "/");
    await expect(page.getByText("This server is read-only")).toBeVisible();
    await structural(page, "branded read-only");
    await axe(page, "branded read-only (dark)");
  });

  test("dark mode follows the system preference unless the server forces a theme", async ({ browser }) => {
    const dark = await browser.newContext({ colorScheme: "dark" });
    const p = await dark.newPage();
    await p.goto(OPEN + "/");
    await expect(p.getByLabel("Secret", { exact: true })).toBeVisible();
    const bgDark = await p.evaluate(() => getComputedStyle(document.body).backgroundColor);
    await axe(p, "system dark mode");
    const light = await browser.newContext({ colorScheme: "light" });
    const q = await light.newPage();
    await q.goto(OPEN + "/");
    await expect(q.getByLabel("Secret", { exact: true })).toBeVisible();
    const bgLight = await q.evaluate(() => getComputedStyle(document.body).backgroundColor);
    expect(bgDark).not.toBe(bgLight);
    // BRANDED forces dark even for a light-mode visitor.
    await q.goto(BRANDED + "/");
    await expect(q.locator("html")).toHaveAttribute("data-theme", "dark");
    await dark.close();
    await light.close();
  });

  test("reduced motion is respected", async ({ browser }) => {
    const ctx = await browser.newContext({ reducedMotion: "reduce" });
    const page = await ctx.newPage();
    const s = await createSecret(page, OPEN, { text: "still" });
    await page.goto("about:blank");
    await page.goto(s.link);
    await page.getByRole("button", { name: "Reveal secret" }).click();
    const anim = await page.getByLabel("Secret content").evaluate((el) => {
      const cs = getComputedStyle(el);
      return { name: cs.animationName, duration: cs.animationDuration };
    });
    expect(anim.name === "none" || parseFloat(anim.duration) <= 0.01).toBe(true);
    await ctx.close();
  });
});
