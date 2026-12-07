import { createSecret, expect, login, openFresh, signInInPage, SSO, test, uniqueEmail } from "./fixtures";

test.describe("OIDC sign-in (mock provider)", () => {
  test("signed-out visitors must sign in to create, and are sent back where they were", async ({ page }) => {
    await page.goto(SSO + "/request");
    await expect(page.getByRole("heading", { name: "Sign in to request secrets" }).or(page.getByRole("heading", { name: /Sign in to/ }))).toBeVisible();
    await page.goto(SSO + "/");
    await expect(page.getByRole("heading", { name: "Sign in to create secrets" })).toBeVisible();
    await expect(page.getByLabel("Secret", { exact: true })).toHaveCount(0);

    await page.getByRole("main").getByRole("link", { name: "Sign in" }).click();
    await page.locator("#email").fill(uniqueEmail("alice"));
    await page.getByRole("button", { name: "Sign in" }).click();
    await expect(page).toHaveURL(SSO + "/");
    await expect(page.getByLabel("Secret", { exact: true })).toBeVisible();
  });

  test("the API refuses anonymous creation", async ({ request }) => {
    const r = await request.post(`${SSO}/api/secrets`, {
      headers: { "X-Hush-Client": "1" },
      data: { ciphertext: "AQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", expiresIn: 3600, oneTime: true, passwordProtected: false, hasFile: false, fileSize: 0 },
    });
    expect(r.status()).toBe(401);
  });

  test("email domains outside the allow-list are rejected", async ({ page }) => {
    await signInInPage(page, "mallory@evil.test");
    await expect(page.getByRole("heading", { name: "Sign-in failed" })).toBeVisible();
    await expect(page.getByText(/not allowed to use this service/)).toBeVisible();
    await page.goto(SSO + "/");
    await expect(page.getByRole("heading", { name: "Sign in to create secrets" })).toBeVisible();
  });

  test("look-alike domains are rejected", async ({ page }) => {
    await signInInPage(page, "eve@example.com.evil.test");
    await expect(page.getByRole("heading", { name: "Sign-in failed" })).toBeVisible();
  });

  test("individually allow-listed emails outside the domain can sign in", async ({ page }) => {
    await login(page, "guest@partner.test");
    await expect(page.getByText("Signed in as guest@partner.test")).toBeVisible();
  });

  test("unverified emails are rejected", async ({ page }) => {
    await page.goto(`${SSO}/auth/login?next=/`);
    await page.locator("#email").fill(uniqueEmail("unverified"));
    await page.getByLabel("Email verified").uncheck();
    await page.getByRole("button", { name: "Sign in" }).click();
    await expect(page.getByText(/not verified/)).toBeVisible();
  });

  test("open redirects via ?next= are neutralised", async ({ page }) => {
    await signInInPage(page, uniqueEmail("redir"), "//evil.test/phish");
    await expect(page).toHaveURL(SSO + "/");
  });

  test("sign out ends the session", async ({ page }) => {
    const email = uniqueEmail("bye");
    await login(page, email);
    await expect(page.getByText(`Signed in as ${email}`)).toBeVisible();
    await page.getByRole("button", { name: "Sign out" }).click();
    await expect(page.getByRole("link", { name: "Sign in" }).first()).toBeVisible();
    const me = await page.evaluate(() => fetch("/api/me").then((r) => r.json()));
    expect(me.user).toBeNull();
  });

  test("sign out revokes the session on the server, not just in this browser", async ({ page, request }) => {
    const email = uniqueEmail("stolen");
    await login(page, email);
    await expect(page.getByText(`Signed in as ${email}`)).toBeVisible();
    const cookie = (await page.context().cookies(SSO)).find((c) => c.name.endsWith("hush_session"));
    expect(cookie).toBeTruthy();
    const header = { Cookie: `${cookie!.name}=${cookie!.value}` };
    // A copy of the cookie works while the session is live...
    expect((await (await request.get(`${SSO}/api/me`, { headers: header })).json()).user?.email).toBe(email);
    await page.getByRole("button", { name: "Sign out" }).click();
    await expect(page.getByRole("link", { name: "Sign in" }).first()).toBeVisible();
    // ...and stops working everywhere after sign-out.
    expect((await (await request.get(`${SSO}/api/me`, { headers: header })).json()).user).toBeNull();
  });

  test("the session is ignored on requests from other sites", async ({ page, request }) => {
    const email = uniqueEmail("xsite");
    await login(page, email);
    await expect(page.getByText(`Signed in as ${email}`)).toBeVisible();
    const cookie = (await page.context().cookies(SSO)).find((c) => c.name.endsWith("hush_session"))!;
    const base = { Cookie: `${cookie.name}=${cookie.value}` };
    const me = async (h: Record<string, string>) => (await (await request.get(`${SSO}/api/me`, { headers: { ...base, ...h } })).json()).user;
    expect((await me({ "Sec-Fetch-Site": "same-origin" }))?.email).toBe(email);
    expect(await me({ "Sec-Fetch-Site": "cross-site" })).toBeNull();
    expect(await me({ Origin: "https://evil.test" })).toBeNull();
  });

  test("recipients never need to sign in", async ({ page, browser }) => {
    await login(page, uniqueEmail("sender"));
    const s = await createSecret(page, SSO, { text: "for an outsider" });
    const outsider = await (await browser.newContext()).newPage();
    await outsider.goto(s.link);
    await outsider.getByRole("button", { name: "Reveal secret" }).click();
    await expect(outsider.getByLabel("Secret content")).toHaveText("for an outsider");
    await outsider.context().close();
  });
});

test.describe("My links dashboard", () => {
  test("lists, tracks and revokes the user's own secrets", async ({ page, browser }) => {
    const email = uniqueEmail("dash");
    await login(page, email);
    const opened = await createSecret(page, SSO, { text: "will be opened" });
    const pending = await createSecret(page, SSO, { text: "will be revoked", multiView: true });

    const other = await (await browser.newContext()).newPage();
    await other.goto(opened.link);
    await other.getByRole("button", { name: "Reveal secret" }).click();
    await expect(other.getByLabel("Secret content")).toBeVisible();

    await page.goto(SSO + "/dashboard");
    await expect(page.getByRole("heading", { name: "My links" })).toBeVisible();
    const rows = page.locator(".rows").first().locator("li");
    await expect(rows).toHaveCount(2);
    await expect(page.getByText("Opened and destroyed")).toBeVisible();

    const active = rows.filter({ has: page.getByRole("button", { name: "Delete" }) });
    await expect(active).toHaveCount(1);
    await active.getByRole("button", { name: "Delete" }).click();
    await active.getByRole("button", { name: "Delete now" }).click();
    await expect(rows.filter({ has: page.getByRole("button", { name: "Delete" }) })).toHaveCount(0);

    await openFresh(other, pending.link);
    await expect(other.getByRole("heading", { name: "This secret isn't available" })).toBeVisible();
    await other.context().close();
  });

  test("another user can't see or revoke my secrets", async ({ page, browser, request }) => {
    await login(page, uniqueEmail("owner"));
    const s = await createSecret(page, SSO, { text: "mine", multiView: true });

    const intruder = await (await browser.newContext()).newPage();
    await login(intruder, uniqueEmail("intruder"));
    await intruder.goto(SSO + "/dashboard");
    await expect(intruder.getByText("You haven't shared anything yet.")).toBeVisible();
    const status = await intruder.evaluate(
      (id) => fetch(`/api/me/secrets/${id}`, { method: "DELETE", headers: { "X-Hush-Client": "1" } }).then((r) => r.status),
      s.id,
    );
    expect(status).toBe(404);
    await intruder.context().close();

    // Still readable.
    expect((await request.get(`${SSO}/api/secrets/${s.id}`)).status()).toBe(200);
  });

  test("requests appear with an inbox shortcut and can be cancelled", async ({ page, browser }) => {
    const email = uniqueEmail("req");
    await login(page, email, "/request");
    await page.getByLabel("What do you need?").fill("VPN pre-shared key");
    await page.getByRole("button", { name: "Create request link" }).click();
    await expect(page.getByLabel("Link to send")).toBeVisible();

    await page.goto(SSO + "/dashboard");
    const row = page.locator("li", { hasText: "VPN pre-shared key" });
    await expect(row).toBeVisible();
    await row.getByRole("link", { name: "Open inbox" }).click();
    await expect(page.getByRole("heading", { name: "No reply yet" })).toBeVisible();
    expect(page.url()).not.toContain("#");

    // Another browser of the same user can't read the label or open the inbox: the keys are local.
    const other = await (await browser.newContext()).newPage();
    await login(other, email, "/dashboard");
    const otherRows = other.getByRole("region", { name: "Requests" }).getByRole("listitem");
    await expect(otherRows).toHaveCount(1);
    await expect(otherRows.first()).toContainText("Encrypted request (open it in the browser that created it)");
    await expect(otherRows.first()).not.toContainText("VPN pre-shared key");
    await expect(otherRows.first().getByRole("link", { name: "Open inbox" })).toHaveCount(0);
    await other.context().close();

    await page.goto(SSO + "/dashboard");
    await row.getByRole("button", { name: "Cancel" }).click();
    await row.getByRole("button", { name: "Cancel request" }).click();
    await expect(row.getByText(/cancelled/i)).toBeVisible();
  });

  test("dashboard asks anonymous visitors to sign in", async ({ page }) => {
    await page.goto(SSO + "/dashboard");
    await expect(page.getByRole("heading", { name: "Sign in to see your links" })).toBeVisible();
  });
});
