/**
 * A separately hosted UI (README "Hosting the UI separately"): web/dist on a static host
 * (e2e/static-ui.mjs, with the README's CSP and headers) and Hush as the API on another origin,
 * named by the static host's /config.json.
 *
 * - "split": UI http://localhost:18412, API http://localhost:18411: same site, SameSite=Lax.
 * - "split-xsite": UI http://127.0.0.1:18415, API https://localhost:18414 (self-signed):
 *   different sites, SameSite=None; Secure. Chrome treats the http 127.0.0.1 page as a secure
 *   context, and sends the API's SameSite=None cookie on the UI's credentialed CORS requests
 *   (Playwright's Chrome allows third-party cookies; Safari and Firefox would not, see README).
 */
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import type { BrowserContext, Page } from "@playwright/test";
import {
  BAD_CONFIG_UI,
  NO_CONFIG_UI,
  SPLIT_API,
  SPLIT_UI,
  SPLIT_UNLISTED,
  XSITE_API,
  XSITE_UI,
  createSecret,
  expect,
  openFresh,
  test,
  testBytes,
  uniqueEmail,
} from "./fixtures";
import { NEW_BUILD, distBuild, expectNotice, markDocument, reloadedFor, requestAndWait, sameDocument, serveNewBuild } from "./build-skew";
import { CLS_BUDGET, layoutShifts, recordLayoutShifts } from "./layout-shift";

interface Seen {
  url: string;
  headers: Record<string, string>;
}

/** Records every request a context makes (URL and all headers), to prove what never leaves. */
function watch(context: BrowserContext): Seen[] {
  const seen: Seen[] = [];
  context.on("request", (r) => {
    void r.allHeaders().then(
      (headers) => seen.push({ url: r.url(), headers }),
      () => seen.push({ url: r.url(), headers: {} }),
    );
  });
  return seen;
}

/** Nothing the browser sent anywhere carries `secret` (the #key part of a link). */
function expectNeverSent(seen: Seen[], secret: string) {
  for (const s of seen) {
    expect(s.url, "a request URL carries the key").not.toContain(secret);
    for (const [k, v] of Object.entries(s.headers)) expect(`${k}: ${v}`, `a request header carries the key (${s.url})`).not.toContain(secret);
  }
}

/**
 * The real sign-in flow: the UI's link, the mock IdP's form, then its redirect chain (IdP ->
 * the API's callback -> the separate UI), which the IdP page's CSP form-action must allow
 * (Chrome applies it to the redirects after the POST; a violation fails the test).
 */
async function signIn(page: Page, ui: string, api: string, email: string) {
  await page.goto(ui + "/");
  await page.getByRole("banner").getByRole("link", { name: "Sign in" }).click();
  await expect(page.getByRole("heading", { name: "Mock sign-in" })).toBeVisible();
  expect(new URL(page.url()).origin).toBe(api);
  await page.locator("#email").fill(email);
  await page.getByRole("button", { name: "Sign in" }).click();
  await expect(page).toHaveURL(ui + "/");
  await expect(page.getByText(`Signed in as ${email}`)).toBeVisible();
}

/**
 * The real sign-out flow with auth.logout_redirect: the API sends the browser to the mock IdP's
 * end_session endpoint with post_logout_redirect_uri on the separate UI, which it accepts and
 * redirects back to.
 */
async function signOut(page: Page, ui: string, api: string) {
  const ended = page.waitForResponse((r) => r.url().startsWith(`${api}/mock-oidc/logout?`));
  await page.getByRole("button", { name: "Sign out" }).click();
  const r = await ended;
  expect(new URL(r.url()).searchParams.get("post_logout_redirect_uri")).toBe(ui + "/");
  expect(r.status()).toBe(302);
  expect(r.headers().location).toBe(ui + "/");
  await expect(page).toHaveURL(ui + "/");
}

test.describe("separately hosted UI, same site (SameSite=Lax)", () => {
  test("boots from config.json: API calls, theme and headers", async ({ page }) => {
    const seen = watch(page.context());
    const responses: Record<string, Record<string, string>> = {};
    page.on("response", (r) => {
      if (r.url() === `${SPLIT_UI}/` || r.url() === `${SPLIT_API}/api/config`) responses[r.url()] = r.headers();
    });
    await recordLayoutShifts(page);
    await page.goto(SPLIT_UI + "/");
    await expect(page.getByLabel("Secret", { exact: true })).toBeVisible();
    await page.waitForTimeout(400);
    const shifts = await layoutShifts(page);
    expect(shifts.total, JSON.stringify(shifts.entries)).toBeLessThan(CLS_BUDGET);

    // Theme from the API's /api/config, applied at runtime (no server-rendered shell here).
    await expect(page).toHaveTitle("Split Hush");
    await expect(page.locator(".brand-logo")).toHaveAttribute("src", new RegExp(`^${SPLIT_API}/branding/logo\\.svg`));
    await expect(page.locator('link[rel~="icon"]')).toHaveAttribute("href", new RegExp(`^${SPLIT_API}/branding/logo\\.svg`));
    await expect(page.locator('meta[name="theme-color"]')).toHaveAttribute("content", "#c2410c");
    await expect(page.locator("#hush-custom-css")).toHaveAttribute("href", new RegExp(`^${SPLIT_API}/branding/custom\\.css`));
    expect(await page.locator(".brand-name").evaluate((el) => getComputedStyle(el).letterSpacing)).toBe("3px");
    await expect.poll(() => page.evaluate(() => (document.querySelector(".brand-logo") as HTMLImageElement).naturalWidth)).toBeGreaterThan(0);

    // The page's headers are the static host's (README), the API's carry exact-origin CORS.
    expect(responses[`${SPLIT_UI}/`]!["content-security-policy"]).toContain(`connect-src 'self' ${SPLIT_API}`);
    const cfgHeaders = responses[`${SPLIT_API}/api/config`]!;
    expect(cfgHeaders["access-control-allow-origin"]).toBe(SPLIT_UI);
    expect(cfgHeaders["access-control-allow-credentials"]).toBe("true");

    const api = seen.filter((s) => s.url.startsWith(SPLIT_API + "/api/"));
    expect(api.map((s) => new URL(s.url).pathname)).toContain("/api/config");
    for (const s of api) {
      expect(s.headers.origin).toBe(SPLIT_UI);
      expect(s.headers.referer, `Referer sent to ${s.url}`).toBeUndefined();
    }
    expect(seen.some((s) => s.url === `${SPLIT_UI}/config.json`)).toBe(true);
  });

  test("text: create and open; the key never leaves the browser", async ({ page, browser }) => {
    const seen = watch(page.context());
    const s = await createSecret(page, SPLIT_UI, { text: "split text secret" });
    expect(s.link.startsWith(`${SPLIT_UI}/s/`)).toBe(true);
    const key = new URL(s.link).hash.slice(1);
    expect(key.length).toBeGreaterThan(20);

    const ctx = await browser.newContext();
    const seenByRecipient = watch(ctx);
    const recipient = await ctx.newPage();
    await recipient.goto(s.link);
    await expect(recipient.getByRole("button", { name: "Reveal secret" })).toBeVisible();
    expect(new URL(recipient.url()).hash).toBe(""); // stripped from the address bar, as before
    await recipient.getByRole("button", { name: "Reveal secret" }).click();
    await expect(recipient.getByLabel("Secret content")).toHaveText("split text secret");
    const opened = seenByRecipient.filter((r) => r.url.startsWith(SPLIT_API));
    expect(opened.map((r) => `${new URL(r.url).pathname}`)).toContain(`/api/secrets/${s.id}/open`);
    expectNeverSent([...seen, ...seenByRecipient], key);
    await ctx.close();
  });

  test("file: create, then download from the API, byte-exact", async ({ page }) => {
    const data = testBytes(1_300_000, 11);
    const seen = watch(page.context());
    const s = await createSecret(page, SPLIT_UI, {
      file: { name: "split.bin", mimeType: "application/octet-stream", buffer: data },
      note: "via the static host",
    });
    expect(seen.some((r) => r.url === `${SPLIT_API}/api/secrets/${s.id}/file` && r.headers["x-upload-token"])).toBe(true);
    await openFresh(page, s.link);
    const dl = page.waitForEvent("download");
    await page.getByRole("button", { name: "Reveal and download" }).click();
    const got = readFileSync((await (await dl).path())!);
    expect(got.equals(data)).toBe(true);
    await expect(page.getByText("via the static host")).toBeVisible();
    expect(seen.some((r) => r.url === `${SPLIT_API}/api/secrets/${s.id}/file` && r.headers["x-download-token"])).toBe(true);
    expectNeverSent(seen, new URL(s.link).hash.slice(1));
  });

  test("secret request: create, reply from another browser, read in the inbox", async ({ page, browser }) => {
    await page.goto(SPLIT_UI + "/request");
    await page.getByLabel("What do you need?").fill("The split DB password");
    await page.getByRole("button", { name: "Create request link" }).click();
    const respondLink = await page.getByLabel("Link to send").inputValue();
    expect(respondLink.startsWith(`${SPLIT_UI}/r/`)).toBe(true);

    const ctx = await browser.newContext();
    const responder = await ctx.newPage();
    await responder.goto(respondLink);
    await expect(responder.getByText("The split DB password")).toBeVisible();
    await responder.getByLabel("Secret", { exact: true }).fill("split-reply");
    await responder.getByRole("button", { name: "Encrypt and send" }).click();
    await expect(responder.getByRole("heading", { name: "Sent" })).toBeVisible();
    await ctx.close();

    await page.getByRole("link", { name: "Open inbox" }).click();
    await page.getByRole("button", { name: "Reveal reply" }).click();
    await expect(page.getByLabel("Secret content")).toHaveText("split-reply");
  });

  test("receipts: the tracking page follows the secret", async ({ page }) => {
    const s = await createSecret(page, SPLIT_UI, { text: "tracked across origins" });
    expect(s.trackingLink!.startsWith(`${SPLIT_UI}/receipt#`)).toBe(true);
    await openFresh(page, s.trackingLink!);
    await expect(page.getByRole("heading", { name: "Secret status" })).toBeVisible();
    await openFresh(page, s.link);
    await page.getByRole("button", { name: "Reveal secret" }).click();
    await expect(page.getByLabel("Secret content")).toHaveText("tracked across origins");
    await openFresh(page, s.trackingLink!);
    await expect(page.getByText("Opened and destroyed").first()).toBeVisible();
  });

  test("OIDC sign-in and sign-out via the mock provider; SameSite=Lax session", async ({ page }) => {
    const email = uniqueEmail("split");
    await signIn(page, SPLIT_UI, SPLIT_API, email);
    const cookie = (await page.context().cookies(SPLIT_API)).find((c) => c.name.endsWith("hush_session"));
    expect(cookie?.sameSite).toBe("Lax");

    const s = await createSecret(page, SPLIT_UI, { text: "listed on my dashboard" });
    await page.getByRole("navigation", { name: "Main" }).getByRole("link", { name: "My links" }).click();
    await expect(page.getByRole("heading", { name: "My links" })).toBeVisible();
    await expect(page.locator(".rows").first().locator("li")).toHaveCount(1);
    expect(s.id).toBeTruthy();

    const me = () => page.evaluate((api) => fetch(`${api}/api/me`, { credentials: "include" }).then((r) => r.json()), SPLIT_API);
    expect((await me()).user?.email).toBe(email);
    await signOut(page, SPLIT_UI, SPLIT_API);
    await expect(page.getByRole("banner").getByRole("link", { name: "Sign in" })).toBeVisible();
    expect((await me()).user).toBeNull();
  });

  test("static host: pages with IDs stay out of shared caches; assets carry SRI", async ({ page, request }) => {
    for (const path of ["/s/AbCdEfGh1234", "/r/AbCdEfGh1234", "/inbox/AbCdEfGh1234", "/unknown"]) {
      const h = (await request.get(SPLIT_UI + path)).headers();
      expect([h["cache-control"], h["cdn-cache-control"], h["surrogate-control"]], path).toEqual(["private, no-cache", "no-store", "no-store"]);
    }
    for (const path of ["/", "/help", "/request"]) {
      const h = (await request.get(SPLIT_UI + path)).headers();
      expect([h["cache-control"], h["cdn-cache-control"]], path).toEqual(["no-cache", undefined]);
    }
    // Build-time Subresource Integrity: every script and stylesheet tag, matching the bytes.
    const dist = resolve(import.meta.dirname, "../dist");
    const html = readFileSync(resolve(dist, "index.html"), "utf8");
    const tags = [...html.matchAll(/<(?:script|link rel="stylesheet")[^>]*?(?:src|href)="\/(assets\/[^"]+)"[^>]*>/g)];
    expect(tags.length).toBeGreaterThanOrEqual(2);
    for (const [tag, file] of tags) {
      const want = "sha384-" + createHash("sha384").update(readFileSync(resolve(dist, file!))).digest("base64");
      expect(tag).toContain(`integrity="${want}"`);
      expect((await request.get(`${SPLIT_UI}/${file}`)).headers()["cache-control"]).toBe("public, max-age=31536000, immutable");
    }
    // The browser enforces it (a mismatch would be a console error, failing every test here).
    await page.goto(SPLIT_UI + "/help");
    await expect(page.getByRole("heading", { name: /How .* works/ })).toBeVisible();
  });

  test("a new API build: the static page's own build ID, the notice, then a full load", async ({ page }) => {
    // The static host serves web/dist as built: its meta tag (written by the Vite build) is the
    // only baseline, and it names the build the API embeds.
    const html = await (await page.request.get(SPLIT_UI + "/")).text();
    expect(html.match(/<meta name="hush-build"[^>]*>/g)).toEqual([`<meta name="hush-build" content="${distBuild()}">`]);
    expect((await page.request.get(SPLIT_API + "/api/config")).headers()["x-hush-build"]).toBe(distBuild());

    await page.clock.install();
    await recordLayoutShifts(page);
    await serveNewBuild(page, SPLIT_API);
    const s = {
      label: "What do you need?",
      create: "Create request link",
      ready: "Your request is ready",
      title: "Update available.",
      announce: "An update is available. Reload the page to use the new version.",
      reload: "Reload",
      dismiss: "Dismiss",
    };
    await requestAndWait(page, SPLIT_UI, SPLIT_API, s);
    await expectNotice(page, s, "split: update notice");
    await markDocument(page);
    await page.getByRole("navigation", { name: "Main" }).getByRole("link", { name: "Help" }).click();
    await expect(page).toHaveURL(SPLIT_UI + "/help");
    await expect(page.getByRole("heading", { level: 1 })).toBeVisible();
    expect(await sameDocument(page), "a full page load").toBe(false);
    expect(await reloadedFor(page)).toBe(NEW_BUILD);
  });

  test("the embedded UI on the API's origin redirects to the separate UI", async ({ page }) => {
    await page.goto(`${SPLIT_API}/help`);
    await expect(page).toHaveURL(`${SPLIT_UI}/help`);
    await expect(page.getByRole("heading", { name: /How .* works/ })).toBeVisible();
  });
});

test.describe("separately hosted UI, another site (SameSite=None; Secure)", () => {
  test.use({ ignoreHTTPSErrors: true });

  test("sign in, create, open and sign out across sites", async ({ page, browser }) => {
    const email = uniqueEmail("xsite");
    await page.goto(XSITE_UI + "/");
    await expect(page.getByRole("heading", { name: "Sign in to create secrets" })).toBeVisible();
    await signIn(page, XSITE_UI, XSITE_API, email);
    const cookie = (await page.context().cookies(XSITE_API)).find((c) => c.name.endsWith("hush_session"));
    expect(cookie?.name).toBe("__Host-hush_session");
    expect(cookie?.sameSite).toBe("None");
    expect(cookie?.secure).toBe(true);
    expect(await page.context().cookies(XSITE_UI)).toHaveLength(0); // the session lives on the API's site only

    const s = await createSecret(page, XSITE_UI, { text: "across sites" });
    expect(s.link.startsWith(`${XSITE_UI}/s/`)).toBe(true);
    const ctx = await browser.newContext({ ignoreHTTPSErrors: true });
    const recipient = await ctx.newPage();
    await recipient.goto(s.link);
    await recipient.getByRole("button", { name: "Reveal secret" }).click();
    await expect(recipient.getByLabel("Secret content")).toHaveText("across sites");
    await ctx.close();

    await page.getByRole("navigation", { name: "Main" }).getByRole("link", { name: "My links" }).click();
    await expect(page.locator(".rows").first().locator("li")).toHaveCount(1);
    await signOut(page, XSITE_UI, XSITE_API);
    await expect(page.getByRole("heading", { name: "Sign in to create secrets" })).toBeVisible();
  });
});

test.describe("separately hosted UI: refusals", () => {
  test("an origin the API doesn't list can't use it", async ({ page }) => {
    const seen = watch(page.context());
    await page.goto(SPLIT_UNLISTED + "/");
    await expect(page.getByRole("heading", { name: "Can't reach the server" })).toBeVisible();
    expect(seen.some((s) => s.url === `${SPLIT_API}/api/config`)).toBe(true);
    // The API's preflight answer for that origin carries no CORS grant.
    const pre = await page.request.fetch(`${SPLIT_API}/api/secrets`, {
      method: "OPTIONS",
      headers: { Origin: SPLIT_UNLISTED, "Access-Control-Request-Method": "POST", "Access-Control-Request-Headers": "x-hush-client" },
    });
    expect(pre.status()).toBe(403);
    expect(pre.headers()["access-control-allow-origin"]).toBeUndefined();
  });

  test("an invalid apiUrl fails closed", async ({ page }) => {
    const seen = watch(page.context());
    await page.goto(BAD_CONFIG_UI + "/");
    await expect(page.getByRole("heading", { name: "This site isn't set up correctly" })).toBeVisible();
    expect(seen.some((s) => new URL(s.url).hostname === "api.example.com")).toBe(false);
  });

  test("without config.json the UI stays on its own origin", async ({ page }) => {
    const seen = watch(page.context());
    await page.goto(NO_CONFIG_UI + "/");
    await expect(page.getByRole("heading", { name: "Can't reach the server" })).toBeVisible();
    expect(seen.some((s) => s.url === `${NO_CONFIG_UI}/api/config`)).toBe(true);
    expect(seen.every((s) => s.url.startsWith(NO_CONFIG_UI))).toBe(true);
  });
});
