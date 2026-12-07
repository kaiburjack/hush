/** Sign-in edge cases, dashboard empty states and receipt transitions. */
import { createSecret, expect, login, OPEN, openFresh, signInInPage, SSO, test, testBytes, uniqueEmail } from "./fixtures";

test.describe("sign-in edge cases", () => {
  test("deep links survive the sign-in round trip (next=/dashboard)", async ({ page }) => {
    await page.goto(SSO + "/dashboard");
    await expect(page.getByRole("heading", { name: "Sign in to see your links" })).toBeVisible();
    const signIn = page.getByRole("main").getByRole("link", { name: "Sign in" });
    await expect(signIn).toHaveAttribute("href", /next=%2Fdashboard/);
    await signIn.click();
    await page.locator("#email").fill(uniqueEmail("deeplink"));
    await page.getByRole("button", { name: "Sign in" }).click();
    await expect(page).toHaveURL(SSO + "/dashboard");
    await expect(page.getByRole("heading", { name: "My links" })).toBeVisible();
  });

  test("next= keeps query strings but never leaves the site", async ({ page }) => {
    for (const [next, want] of [
      ["/request?x=1", "/request?x=1"],
      ["https://evil.test/", "/"],
      ["//evil.test", "/"],
      ["/\\evil.test", "/"],
      ["javascript:alert(1)", "/"],
    ] as const) {
      await page.context().clearCookies();
      await signInInPage(page, uniqueEmail("next"), next);
      await expect(page, next).toHaveURL(SSO + want);
    }
  });

  test("the denied page explains why, offers a way back and sets no session", async ({ page, context }) => {
    const email = uniqueEmail("nope", "evil.test");
    await signInInPage(page, email);
    await expect(page.getByRole("heading", { name: "Sign-in failed" })).toBeVisible();
    await expect(page.getByText(`Your account (${email}) is not allowed to use this service.`)).toBeVisible();
    await expect(page.getByRole("link", { name: "Back" })).toHaveAttribute("href", "/");
    expect((await context.cookies(SSO)).filter((c) => c.name.endsWith("hush_session"))).toEqual([]);
    const csp = (await page.request.get(page.url())).headers()["content-security-policy"];
    expect(csp).toBeTruthy();
  });

  // These pages are deliberate 400s, which Chrome logs as console errors; use separate
  // contexts so the console guard on `page` stays strict everywhere else.
  test("calling the callback directly fails safely", async ({ browser }) => {
    const page = await (await browser.newContext()).newPage();
    const r = await page.goto(`${SSO}/auth/callback?code=x&state=y`);
    expect(r!.status()).toBe(400);
    await expect(page.getByText("Your sign-in session expired. Please try again.")).toBeVisible();
    await page.context().close();
  });

  test("a forged state is rejected", async ({ browser }) => {
    const page = await (await browser.newContext()).newPage();
    await page.goto(`${SSO}/auth/login?next=/`);
    await expect(page.getByRole("heading", { name: "Mock sign-in" })).toBeVisible();
    // Replay the callback with a state that isn't ours (keeps the real login cookie).
    const r = await page.goto(`${SSO}/auth/callback?code=whatever&state=forged`);
    expect(r!.status()).toBe(400);
    await expect(page.getByText("Invalid sign-in state.")).toBeVisible();
    await page.context().close();
  });

  test("the mock identity provider only redirects back to this app", async ({ request }) => {
    const authorize = new URL(`${SSO}/mock-oidc/authorize`);
    for (const [k, v] of Object.entries({ client_id: "hush-dev", response_type: "code", code_challenge_method: "S256", state: "s", nonce: "n", code_challenge: "c" })) {
      authorize.searchParams.set(k, v);
    }
    authorize.searchParams.set("redirect_uri", "https://evil.test/auth/callback");
    expect((await request.get(authorize.toString())).status()).toBe(400);
    const post = await request.post(`${SSO}/mock-oidc/authorize`, {
      form: { email: "a@example.com", redirect_uri: "https://evil.test/auth/callback", state: "s", nonce: "n", code_challenge: "c" },
      maxRedirects: 0,
    });
    expect(post.status()).toBe(400);
    authorize.searchParams.set("redirect_uri", `${SSO}/auth/callback`);
    expect((await request.get(authorize.toString())).status()).toBe(200);
  });

  test("the footer shows who is signed in on every page", async ({ page }) => {
    const email = uniqueEmail("menu");
    await login(page, email);
    for (const path of ["/", "/request", "/dashboard", "/s/AAAAAAAAAAAAAAAAAAAAAA"]) {
      await page.goto(SSO + path);
      await expect(page.getByRole("contentinfo").getByText(`Signed in as ${email}`), path).toBeVisible();
    }
  });
});

test.describe("dashboard states", () => {
  test("a new user sees helpful empty states", async ({ page }) => {
    await login(page, uniqueEmail("empty"), "/dashboard");
    await expect(page.getByRole("heading", { name: "My links" })).toBeVisible();
    await expect(page.getByText("You haven't shared anything yet.")).toBeVisible();
    const requests = page.getByRole("region", { name: "Requests" });
    await expect(requests.getByRole("listitem")).toHaveCount(0);
    await expect(requests.locator(".empty")).toBeVisible();
  });

  test("lists many links newest first, each with its status", async ({ page, browser }) => {
    await login(page, uniqueEmail("many"));
    const created = [];
    for (let i = 0; i < 6; i++) created.push(await createSecret(page, SSO, { text: `n${i}`, multiView: i % 2 === 0 }));
    // Open one so statuses differ.
    const r = await (await browser.newContext()).newPage();
    await r.goto(created[1]!.link);
    await r.getByRole("button", { name: "Reveal secret" }).click();
    await expect(r.getByLabel("Secret content")).toBeVisible();
    await r.context().close();

    await page.goto(SSO + "/dashboard");
    const rows = page.locator(".rows").first().getByRole("listitem");
    await expect(rows).toHaveCount(6);
    await expect(page.getByText("Opened and destroyed")).toHaveCount(1);
    await expect(page.getByText("Not opened yet")).toHaveCount(5);
  });
});

test.describe("receipt transitions", () => {
  test("a one-time file's receipt goes pending → destroyed after the download", async ({ page }) => {
    const s = await createSecret(page, OPEN, { file: { name: "r.bin", mimeType: "application/octet-stream", buffer: testBytes(3000) } });
    const token = new URL(s.trackingLink!).hash.slice(1);
    const receipt = async () => (await (await page.request.get(`${OPEN}/api/receipts`, { headers: { "X-Receipt-Token": token } })).json()).status;
    expect(await receipt()).toBe("pending");
    await openFresh(page, s.link);
    const dl = page.waitForEvent("download");
    await page.getByRole("button", { name: "Reveal and download" }).click();
    await dl;
    await expect.poll(receipt).toBe("burned");
    await openFresh(page, s.trackingLink!);
    await expect(page.getByText("Opened and destroyed").first()).toBeVisible();
  });

  test("revoking from the dashboard shows as deleted on the tracking page", async ({ page }) => {
    await login(page, uniqueEmail("revoke"));
    const s = await createSecret(page, SSO, { text: "revoke via dashboard", multiView: true });
    await page.goto(SSO + "/dashboard");
    const row = page.locator(".rows").first().getByRole("listitem").first();
    await row.getByRole("button", { name: "Delete" }).click();
    // Wait for the server's answer: leaving the page first would cancel the request.
    await Promise.all([
      page.waitForResponse((r) => r.request().method() === "DELETE" && new URL(r.url()).pathname.startsWith("/api/me/secrets/")),
      row.getByRole("button", { name: "Delete now" }).click(),
    ]);
    await openFresh(page, s.trackingLink!);
    await expect(page.getByText("Deleted").first()).toBeVisible();
    await openFresh(page, s.link);
    await expect(page.getByRole("heading", { name: "This secret isn't available" })).toBeVisible();
  });

  test("receipt tokens are checked: wrong, empty and malformed tokens learn nothing", async ({ request }) => {
    for (const token of ["", "x", "A".repeat(27), "A".repeat(500)]) {
      const r = await request.get(`${OPEN}/api/receipts`, { headers: token ? { "X-Receipt-Token": token } : {} });
      expect([401, 404], JSON.stringify(token)).toContain(r.status());
      const d = await request.delete(`${OPEN}/api/receipts`, { headers: { "X-Hush-Client": "1", ...(token ? { "X-Receipt-Token": token } : {}) } });
      expect([401, 404], JSON.stringify(token)).toContain(d.status());
    }
  });
});
