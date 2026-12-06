import { LIMITED, OPEN, SSO, createSecret, expect, openFresh, test } from "./fixtures";

const validEnvelope = "AQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"; // version 1, no password, 30 bytes

test.describe("security properties", () => {
  test("security headers on pages and API", async ({ request }) => {
    const page = await request.get(OPEN + "/s/anything");
    const h = page.headers();
    expect(h["content-security-policy"]).toContain("script-src 'self'");
    expect(h["content-security-policy"]).toContain("frame-ancestors 'none'");
    expect(h["referrer-policy"]).toBe("no-referrer");
    expect(h["x-frame-options"]).toBe("DENY");
    expect(h["x-content-type-options"]).toBe("nosniff");
    const api = await request.get(OPEN + "/api/config");
    expect(api.headers()["cache-control"]).toBe("no-store, no-transform"); // no-transform: no compressing proxy (BREACH)
  });

  test("state-changing API calls without the CSRF header are rejected", async ({ request }) => {
    const r = await request.post(`${OPEN}/api/secrets`, {
      data: { ciphertext: validEnvelope, expiresIn: 3600, oneTime: true, passwordProtected: false, hasFile: false, fileSize: 0 },
    });
    expect(r.status()).toBe(403);
    const logout = await request.post(`${SSO}/auth/logout`, { headers: { Origin: "https://evil.test" } });
    expect(logout.status()).toBe(403);
  });

  test("the server never receives the key or plaintext", async ({ page }) => {
    const bodies: string[] = [];
    const urls: string[] = [];
    page.on("request", (r) => {
      urls.push(r.url());
      const b = r.postData();
      if (b) bodies.push(b);
    });
    const s = await createSecret(page, OPEN, { text: "plaintext-marker-42", password: "pw-marker-99" });
    const key = new URL(s.link).hash.slice(1);
    await openFresh(page, s.link);
    await page.getByLabel("Password", { exact: true }).fill("pw-marker-99");
    await page.getByRole("button", { name: "Reveal secret" }).click();
    await expect(page.getByLabel("Secret content")).toHaveText("plaintext-marker-42");

    const sent = bodies.join("\n") + urls.join("\n");
    expect(sent).not.toContain("plaintext-marker-42");
    expect(sent).not.toContain("pw-marker-99");
    expect(sent).not.toContain(key);
  });

  test("keys and tokens are removed from the address bar and history, reload still works", async ({ page }) => {
    const s = await createSecret(page, OPEN, { text: "no history", multiView: true });
    await openFresh(page, s.link);
    await expect(page.getByRole("button", { name: "Reveal secret" })).toBeVisible();
    expect(page.url()).toBe(`${OPEN}/s/${s.id}`);
    // Same tab reload keeps working (per-tab sessionStorage copy)...
    await page.reload();
    await page.getByRole("button", { name: "Reveal secret" }).click();
    await expect(page.getByLabel("Secret content")).toHaveText("no history");
    // ...but a new tab with the history URL has no key.
    const other = await page.context().newPage();
    await other.goto(page.url());
    await expect(other.getByLabel("Decryption key")).toBeVisible();
    await other.close();

    await openFresh(page, s.trackingLink!);
    await expect(page.getByRole("heading", { name: "Secret status" })).toBeVisible();
    expect(page.url()).toBe(`${OPEN}/receipt`);
    await page.reload();
    await expect(page.getByText(/Opened/).first()).toBeVisible();
  });

  test("rate limiting kicks in and the UI explains it", async ({ page, request }) => {
    // Burst of 3 per IP on the limited instance; use up the budget via the API.
    const statuses: number[] = [];
    for (let i = 0; i < 4; i++) {
      const r = await request.post(`${LIMITED}/api/secrets`, {
        headers: { "X-Hush-Client": "1" },
        data: { ciphertext: validEnvelope, expiresIn: 3600, oneTime: true, passwordProtected: false, hasFile: false, fileSize: 0 },
      });
      statuses.push(r.status());
    }
    expect(statuses).toContain(429);

    await page.goto(LIMITED + "/");
    await page.getByLabel("Secret", { exact: true }).fill("rate limited");
    await page.getByRole("button", { name: "Encrypt and create link" }).click();
    await expect(page.getByText(/too many requests/i)).toBeVisible();
  });

  test("a spoofed X-Forwarded-For does not get a fresh rate-limit budget", async ({ request }) => {
    // The limited instance trusts no proxies, so XFF from a client is ignored.
    // Rejected (CSRF-less) requests count too, so they can't flood the audit log.
    const statuses: number[] = [];
    for (let i = 0; i < 6; i++) {
      const r = await request.post(`${LIMITED}/api/secrets`, {
        headers: { "X-Forwarded-For": `198.51.100.${i + 1}` },
        data: {},
      });
      statuses.push(r.status());
    }
    expect(statuses).toContain(429);
  });

  test("tampered ciphertext is rejected by the browser", async ({ page }) => {
    const s = await createSecret(page, OPEN, { text: "integrity", multiView: true });
    await page.route(`**/api/secrets/${s.id}/open`, async (route) => {
      const res = await route.fetch();
      const json = await res.json();
      const c: string = json.ciphertext;
      const i = c.length - 5;
      json.ciphertext = c.slice(0, i) + (c[i] === "A" ? "B" : "A") + c.slice(i + 1);
      await route.fulfill({ response: res, json });
    });
    await openFresh(page, s.link);
    await page.getByRole("button", { name: "Reveal secret" }).click();
    await expect(page.getByRole("alert")).toBeVisible();
    await expect(page.getByLabel("Secret content")).toHaveCount(0);
  });

  test("layout has no horizontal overflow on a phone", async ({ browser }) => {
    const ctx = await browser.newContext({ viewport: { width: 375, height: 740 }, isMobile: true, deviceScaleFactor: 2 });
    const page = await ctx.newPage();
    for (const path of ["/", "/request", "/receipt#x", "/s/AAAAAAAAAAAAAAAAAAAAAA", "/dashboard"]) {
      await page.goto(OPEN + path);
      await page.waitForLoadState("networkidle");
      expect(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth), path).toBe(true);
    }
    await ctx.close();
  });
});
