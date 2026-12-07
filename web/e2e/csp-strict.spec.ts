/**
 * Strict policy readiness (W3): the built app is served with the strictest headers the backend
 * is moving to (no 'unsafe-inline' styles, Trusted Types with no policies, COEP/CORP, a locked-down
 * Permissions-Policy), injected by rewriting the real server's responses. The main flows must run
 * without a single violation; the shared fixture fails the test on any securitypolicyviolation
 * event or policy warning.
 */
import type { BrowserContext, Page } from "@playwright/test";
import { BRANDED, OPEN, createSecret, expect, openFresh, test, testBytes, VIOLATION_PREFIX, allowClipboard } from "./fixtures";

export const STRICT_CSP = [
  "default-src 'self'",
  "script-src 'self'",
  "style-src 'self'",
  "img-src 'self' data: blob:",
  "connect-src 'self'",
  "font-src 'self' data:",
  "object-src 'none'",
  "base-uri 'none'",
  "form-action 'self'",
  "frame-ancestors 'none'",
  "require-trusted-types-for 'script'",
  // The one policy: it registers the service worker, "/sw.js" only (src/lib/sw.ts).
  "trusted-types hush-sw",
].join("; ");

export const STRICT_PERMISSIONS = [
  "accelerometer=()",
  "bluetooth=()",
  "camera=()",
  "display-capture=()",
  "geolocation=()",
  "gyroscope=()",
  "hid=()",
  "magnetometer=()",
  "microphone=()",
  "midi=()",
  "payment=()",
  "publickey-credentials-get=()",
  "screen-wake-lock=()",
  "serial=()",
  "usb=()",
  "xr-spatial-tracking=()",
  "browsing-topics=()",
  "clipboard-read=(self)",
  "clipboard-write=(self)",
].join(", ");

const STRICT_HEADERS: Record<string, string> = {
  "content-security-policy": STRICT_CSP,
  "cross-origin-embedder-policy": "require-corp",
  "cross-origin-resource-policy": "same-origin",
  "cross-origin-opener-policy": "same-origin",
  "permissions-policy": STRICT_PERMISSIONS,
};

/**
 * STRICT_CSP with the hashes the server's own policy lists for a page's inline boot script and
 * stylesheet (prerendered pages, internal/server/prerender.go): a hash is no 'unsafe-inline'.
 */
export function strictCSPFor(serverCSP: string | undefined): string {
  const hashes = (directive: string) =>
    (new RegExp(`(?:^|;)\\s*${directive}\\s([^;]*)`).exec(serverCSP ?? "")?.[1] ?? "").split(/\s+/).filter((s) => /^'sha(256|384|512)-/.test(s));
  return STRICT_CSP.replace(/script-src 'self'/, ["script-src 'self'", ...hashes("script-src")].join(" ")).replace(
    /style-src 'self'/,
    ["style-src 'self'", ...hashes("style-src")].join(" "),
  );
}

/**
 * Rewrites the headers of every document and asset the context loads from `origin` (API calls
 * pass through untouched, so uploads and streamed downloads behave exactly as in production).
 */
async function serveStrict(context: BrowserContext, origin: string) {
  await context.route(
    (url) => url.origin === origin && !url.pathname.startsWith("/api/"),
    async (route) => {
      const res = await route.fetch();
      const headers = { ...res.headers() };
      const csp = strictCSPFor(headers["content-security-policy"]);
      for (const k of Object.keys(headers)) if (k.toLowerCase() in STRICT_HEADERS) delete headers[k];
      await route.fulfill({ response: res, headers: { ...headers, ...STRICT_HEADERS, "content-security-policy": csp } });
    },
  );
}

async function strictPage(context: BrowserContext, origin = OPEN): Promise<Page> {
  await serveStrict(context, origin);
  return context.newPage();
}

test.describe("strict CSP, Trusted Types, COEP and Permissions-Policy", () => {
  test("the strict headers arrive and are enforced", async ({ context, consoleErrors }) => {
    const page = await strictPage(context);
    const res = await page.goto(OPEN + "/");
    const h = res!.headers();
    const own = (await context.request.get(OPEN + "/")).headers()["content-security-policy"];
    expect(h["content-security-policy"]).toBe(strictCSPFor(own));
    expect(h["content-security-policy"], "only hashes beyond the strict policy").toMatch(/^default-src 'self'; script-src 'self' 'sha256-[\w+/=]+'; style-src 'self' 'sha256-[\w+/=]+';/);
    expect(h["cross-origin-embedder-policy"]).toBe("require-corp");
    expect(h["permissions-policy"]).toBe(STRICT_PERMISSIONS);
    await expect(page.getByRole("button", { name: "Encrypt and create link" })).toBeVisible();
    expect(await page.evaluate(() => self.crossOriginIsolated), "COEP + COOP took effect").toBe(true);

    // Negative controls: a string into a Trusted Types sink throws, and a style attribute is blocked.
    const tt = await page.evaluate(() => {
      try {
        document.createElement("div").innerHTML = "<b>x</b>";
        return "assigned";
      } catch (e) {
        return (e as Error).name;
      }
    });
    expect(tt).toBe("TypeError");
    await page.evaluate(() => document.body.setAttribute("style", "outline: 1px solid red"));
    expect(await page.evaluate(() => getComputedStyle(document.body).outlineStyle)).toBe("none");
    // Both the fixture's violation reports and the browser's own console lines (Chrome's or
    // Firefox's wording) must arrive...
    const expected = [
      (e: string) => e.includes(VIOLATION_PREFIX) && e.includes("require-trusted-types-for"),
      (e: string) => e.includes(VIOLATION_PREFIX) && e.includes("style-src-attr"),
      (e: string) => !e.includes(VIOLATION_PREFIX) && /requires 'TrustedHTML' assignment|blocked assigning to an injection sink/.test(e),
      (e: string) => !e.includes(VIOLATION_PREFIX) && /inline style.*(Content Security Policy|violates the following directive)/i.test(e),
    ];
    await expect.poll(() => expected.map((m) => consoleErrors.some(m))).toEqual([true, true, true, true]);
    // ...and only those deliberate ones are dropped: anything else still fails the test.
    for (let i = consoleErrors.length - 1; i >= 0; i--) {
      if (expected.some((m) => m(consoleErrors[i]!))) consoleErrors.splice(i, 1);
    }
  });

  test("text secret: create, open, reveal, copy", async ({ context, browser }) => {
    const page = await strictPage(context);
    await allowClipboard(context);
    const s = await createSecret(page, OPEN, { text: "strict text secret", password: "pw" });
    await page.getByRole("button", { name: "Copy link" }).click();
    await expect(page.getByRole("button", { name: "Copied" })).toBeVisible();

    const other = await browser.newContext();
    const r = await strictPage(other);
    await r.goto(s.link);
    await r.getByLabel("Password", { exact: true }).fill("pw");
    await r.getByRole("button", { name: "Reveal secret" }).click();
    await expect(r.getByLabel("Secret content")).toHaveText("strict text secret");
    await r.getByRole("button", { name: "Hide" }).click();
    await other.close();
  });

  test("password generator: characters, and a passphrase from the lazily loaded word list", async ({ context }) => {
    const page = await strictPage(context);
    // The word list is data under connect-src 'self' (fetch with integrity), not a script.
    const wordlist: string[] = [];
    page.on("request", (r) => {
      if (/\/assets\/wordlist-[\w-]+\.txt$/.test(new URL(r.url()).pathname)) wordlist.push(r.resourceType());
    });
    await page.goto(OPEN + "/");
    const secret = page.getByLabel("Secret", { exact: true });
    await page.getByRole("button", { name: "Generate password" }).click();
    await expect(secret).toHaveValue(/^.{20}$/);
    await page.getByRole("button", { name: "Password options" }).click();
    await page.getByRole("radio", { name: "Passphrase" }).click();
    await page.getByRole("button", { name: "Generate password" }).click();
    await expect(secret).toHaveValue(/^[a-z-]+(-[a-z-]+){5}$/);
    expect(wordlist).toEqual(["fetch"]);
  });

  test("file secret: create with progress, download and decrypt", async ({ context, browser }) => {
    const page = await strictPage(context);
    const s = await createSecret(page, OPEN, {
      file: { name: "strict.bin", mimeType: "application/octet-stream", buffer: testBytes(1_500_000, 7) },
      note: "strict note",
    });

    const other = await browser.newContext({ acceptDownloads: true });
    const r = await strictPage(other);
    await r.goto(s.link);
    const dl = r.waitForEvent("download");
    await r.getByRole("button", { name: "Reveal and download" }).click();
    const download = await dl;
    expect(download.suggestedFilename()).toBe("strict.bin");
    await expect(r.getByRole("heading", { name: "Your file is ready" })).toBeVisible();
    await expect(r.getByText("strict note")).toBeVisible();
    await other.close();
  });

  test("request flow: create, respond, read the reply", async ({ context, browser }) => {
    const page = await strictPage(context);
    await page.goto(OPEN + "/request");
    await page.getByLabel("What do you need?").fill("strict policy request");
    await page.getByRole("button", { name: "Create request link" }).click();
    const link = await page.getByLabel("Link to send").inputValue();

    const other = await browser.newContext();
    const r = await strictPage(other);
    await r.goto(link);
    await expect(r.getByText("strict policy request")).toBeVisible();
    await r.getByLabel("Secret", { exact: true }).fill("strict reply");
    await r.getByRole("button", { name: "Encrypt and send" }).click();
    await expect(r.getByRole("heading", { name: "Sent" })).toBeVisible();
    await other.close();

    await page.getByRole("link", { name: "Open inbox" }).click();
    await page.getByRole("button", { name: "Reveal reply" }).click();
    await expect(page.getByLabel("Secret content")).toHaveText("strict reply", { timeout: 20_000 });
    await page.goto(OPEN + "/request");
    await expect(page.getByText("Collected", { exact: true })).toBeVisible();
  });

  test("receipts: tracking page, list, delete", async ({ context }) => {
    const page = await strictPage(context);
    const s = await createSecret(page, OPEN, { text: "strict tracked" });
    await openFresh(page, s.trackingLink!);
    await expect(page.getByText("Not opened yet").first()).toBeVisible();
    await openFresh(page, OPEN + "/receipts");
    await expect(page.getByRole("link", { name: "Open tracking page" }).first()).toBeVisible();
    await openFresh(page, s.trackingLink!);
    await page.getByRole("button", { name: "Delete secret now" }).click();
    await page.getByRole("button", { name: "Delete secret", exact: true }).click();
    await expect(page.getByText("Deleted").first()).toBeVisible();
  });

  test("help page, theme switch and language switch", async ({ context }) => {
    const page = await strictPage(context);
    await page.goto(OPEN + "/help");
    await expect(page.getByRole("heading", { name: /How .* works/ })).toBeVisible();

    await page.getByLabel("Color theme").selectOption("dark");
    await expect(page.locator("html")).toHaveAttribute("data-theme", "dark");
    await page.getByLabel("Color theme").selectOption("light");
    await expect(page.locator("html")).toHaveAttribute("data-theme", "light");

    await page.getByRole("group", { name: "Language" }).getByRole("button", { name: "Deutsch" }).click();
    await expect(page.locator("html")).toHaveAttribute("lang", "de");
    await expect(page.getByRole("navigation", { name: "Hauptmenü" }).getByRole("link", { name: "Hilfe" })).toBeVisible();
    await page.reload();
    await expect(page.locator("html")).toHaveAttribute("lang", "de");
    await page.getByRole("group", { name: "Sprache" }).getByRole("button", { name: "English" }).click();
    await expect(page.locator("html")).toHaveAttribute("lang", "en");
    await expect(page.getByRole("link", { name: "Help" })).toBeVisible();
  });

  test("branded instance: theme colors, logo and custom CSS under the strict policy", async ({ context }) => {
    const page = await strictPage(context, BRANDED);
    await page.goto(BRANDED + "/");
    // Rendered into the shell by the server; the app doesn't add it a second time.
    await expect(page.locator('link[rel="stylesheet"][href*="/branding/custom.css"]')).toHaveCount(1);
    // Wait for the custom stylesheet and logo to finish loading (a blocked load would be a violation).
    await page.waitForLoadState("networkidle");
    await expect(page.locator("main")).toBeVisible();
  });
});
