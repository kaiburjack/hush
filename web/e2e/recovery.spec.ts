/**
 * Error recovery (review6 web findings) against the real server, with page.route injecting the
 * failures: lost upload answers (already_uploaded), upload_in_progress with Retry-After, 408
 * too_slow, a proxy's 504 on the one-time open, a page without WebCrypto, requests whose reply
 * file is still uploading ("fulfilling"), and a sign-out the server couldn't revoke everywhere.
 * Every state is checked for layout shifts, and on the phone/tablet projects for overflow and
 * tap targets; the German strings are checked at the same widths.
 */
import { readFileSync } from "node:fs";
import type { Browser, BrowserContext, Page, Route } from "@playwright/test";
import { OPEN, SSO, createSecret, expect, login, openFresh, test, testBytes, uniqueEmail } from "./fixtures";
import { CLS_BUDGET, layoutShifts, recordLayoutShifts } from "./layout-shift";
import { apiError } from "./route-helpers";
import { checkScreen } from "./screen-checks";

const touch = () => !!test.info().project.use.hasTouch;

async function expectStable(page: Page, label: string) {
  await page.waitForTimeout(300);
  const { total, entries } = await layoutShifts(page);
  expect(total, `layout shifts on ${label}:\n${JSON.stringify(entries, null, 1)}`).toBeLessThan(CLS_BUDGET);
}

async function check(page: Page, label: string) {
  await expectStable(page, label);
  await checkScreen(page, label, touch());
}

/** Another person: own cookies and storage, same device class as the project. */
async function otherPage(browser: Browser, opts: Parameters<Browser["newContext"]>[0] = {}) {
  const ctx = await browser.newContext({ ...test.info().project.use, ...opts });
  const p = await ctx.newPage();
  await recordLayoutShifts(p);
  return p;
}

/**
 * The first file PUT reaches the server and is stored, but its answer is lost on the way back
 * (the connection drops): the client can't know the upload worked.
 */
async function loseFirstUploadAnswer(target: Page) {
  let n = 0;
  await target.route("**/api/secrets/*/file", async (route) => {
    if (route.request().method() !== "PUT" || n++ > 0) return route.continue();
    const res = await route.fetch();
    expect(res.status()).toBe(204);
    await route.abort("connectionreset");
  });
}

async function pickFile(page: Page, name: string, buffer: Buffer) {
  await page.getByRole("tab", { name: "File" }).click();
  await page.locator('input[type="file"]').setInputFiles({ name, mimeType: "application/octet-stream", buffer });
}

const REQUEST_UI = {
  en: { label: "What do you need?", create: "Create request link", link: "Link to send" },
  de: { label: "Was benötigen Sie?", create: "Anfrage-Link erstellen", link: "Zu versendender Link" },
};

async function createRequest(page: Page, label: string, lang: keyof typeof REQUEST_UI = "en") {
  const ui = REQUEST_UI[lang];
  await page.goto(OPEN + "/request");
  await page.getByLabel(ui.label).fill(label);
  await page.getByRole("button", { name: ui.create }).click();
  const respondLink = await page.getByLabel(ui.link).inputValue();
  const id = new URL(respondLink).pathname.split("/").pop()!;
  return { id, respondLink, inboxLink: `${OPEN}/inbox/${id}` };
}

/** Rewrites a real JSON answer (GETs only; everything else passes through). */
async function patchJson(target: Page | BrowserContext, pattern: string, patch: (j: Record<string, unknown>) => void) {
  await target.route(pattern, async (route: Route) => {
    if (route.request().method() !== "GET") return route.continue();
    const res = await route.fetch();
    const json = (await res.json()) as Record<string, unknown>;
    patch(json);
    await route.fulfill({ response: res, json });
  });
}

/** What a plain-HTTP page on a real host gets: no crypto.subtle, not a secure context. */
async function withoutWebCrypto(target: Page | BrowserContext) {
  await target.addInitScript(() => {
    Object.defineProperty(Crypto.prototype, "subtle", { get: () => undefined, configurable: true });
    Object.defineProperty(window, "isSecureContext", { get: () => false, configurable: true });
  });
}

test.beforeEach(async ({ page }) => {
  await recordLayoutShifts(page);
});

test.describe("uploads (H2, L11)", () => {
  test("create: a lost upload answer, then Retry upload: already uploaded counts as done", async ({ page, browser }) => {
    const data = testBytes(120_000, 21);
    await loseFirstUploadAnswer(page);
    await page.goto(OPEN + "/");
    await pickFile(page, "lost-answer.bin", data);
    await page.getByRole("button", { name: "Encrypt and create link" }).click();
    await expect(page.getByRole("button", { name: "Retry upload" })).toBeVisible();
    await check(page, "create: upload answer lost");
    await page.getByRole("button", { name: "Retry upload" }).click();
    await expect(page.getByRole("heading", { name: "Your link is ready" })).toBeVisible();
    const link = await page.getByLabel("Secret link").inputValue();

    // The file the first attempt stored is the one the recipient gets.
    const r = await otherPage(browser);
    await r.goto(link);
    const dl = r.waitForEvent("download");
    await r.getByRole("button", { name: "Reveal and download" }).click();
    expect(Buffer.compare(readFileSync((await (await dl).path())!), data)).toBe(0);
    await r.context().close();
  });

  test("create: upload_in_progress is waited out (Retry-After) and the same upload is sent again", async ({ page }) => {
    const bodies: Buffer[] = [];
    await page.route("**/api/secrets/*/file", async (route) => {
      if (route.request().method() !== "PUT") return route.continue();
      bodies.push(route.request().postDataBuffer()!);
      if (bodies.length === 1) return apiError(409, "upload_in_progress", { "Retry-After": "2" })(route);
      return route.continue();
    });
    await page.goto(OPEN + "/");
    await pickFile(page, "busy.bin", testBytes(80_000, 5));
    await page.getByRole("button", { name: "Encrypt and create link" }).click();
    await expect(page.getByText("Waiting for the previous attempt to finish")).toBeVisible();
    await check(page, "create: waiting for an earlier upload");
    await expect(page.getByRole("heading", { name: "Your link is ready" })).toBeVisible({ timeout: 15_000 });
    expect(bodies).toHaveLength(2);
    expect(Buffer.compare(bodies[0]!, bodies[1]!)).toBe(0);
    await expectStable(page, "create: done after waiting");
  });

  test("create: a 408 too_slow is explained; Retry upload finishes", async ({ page }) => {
    let n = 0;
    await page.route("**/api/secrets/*/file", (route) =>
      route.request().method() === "PUT" && n++ === 0 ? apiError(408, "too_slow")(route) : route.continue(),
    );
    await page.goto(OPEN + "/");
    await pickFile(page, "slow.bin", testBytes(60_000, 6));
    await page.getByRole("button", { name: "Encrypt and create link" }).click();
    await expect(page.getByRole("alert")).toContainText("connection was too slow");
    await expect(page.getByRole("alert")).not.toContainText("raw server English");
    await check(page, "create: too slow");
    await page.getByRole("button", { name: "Retry upload" }).click();
    await expect(page.getByRole("heading", { name: "Your link is ready" })).toBeVisible();
  });

  test("respond: a lost reply-upload answer, then Retry upload reaches Sent; the requester gets the file", async ({ page, browser }) => {
    const data = testBytes(150_000, 22);
    const { respondLink, inboxLink } = await createRequest(page, "send the file");
    const responder = await otherPage(browser);
    await loseFirstUploadAnswer(responder);
    let posts = 0;
    responder.on("request", (r) => {
      if (r.method() === "POST" && /\/api\/requests\/[^/]+\/response$/.test(r.url())) posts++;
    });
    await responder.goto(respondLink);
    await pickFile(responder, "reply.bin", data);
    await responder.getByRole("button", { name: "Encrypt and send" }).click();
    await expect(responder.getByRole("button", { name: "Retry upload" })).toBeVisible();
    await expect(responder.getByText("Your reply was saved, but the file upload didn't finish")).toBeVisible();
    await check(responder, "respond: upload answer lost");
    await responder.getByRole("button", { name: "Retry upload" }).click();
    await expect(responder.getByRole("heading", { name: "Sent" })).toBeVisible();
    expect(posts).toBe(1);
    await responder.context().close();

    await openFresh(page, inboxLink);
    const dl = page.waitForEvent("download");
    await page.getByRole("button", { name: "Reveal and download" }).click();
    expect(Buffer.compare(readFileSync((await (await dl).path())!), data)).toBe(0);
  });
});

/** Holds every file upload for `ms` before it reaches the server: the result comes long after the click. */
async function slowUploads(target: Page, ms: number) {
  await target.route("**/api/secrets/*/file", async (route) => {
    if (route.request().method() !== "PUT") return route.continue();
    await new Promise((r) => setTimeout(r, ms));
    await route.continue();
  });
}

/** Scrolls to the very bottom (footer in view), the worst case for a result that changes the page height. */
const scrollToBottom = (page: Page) => page.evaluate(() => window.scrollTo(0, document.documentElement.scrollHeight));

test.describe("slow uploads: the result appears without shifting anything", () => {
  test("create: the link view replaces a scrolled form after a slow upload", async ({ page }) => {
    await slowUploads(page, 1500);
    await page.goto(OPEN + "/");
    await pickFile(page, "slow-upload.bin", testBytes(200_000, 31));
    await scrollToBottom(page);
    await page.getByRole("button", { name: "Encrypt and create link" }).click();
    await expect(page.getByText("Uploading encrypted file")).toBeVisible();
    await expect(page.getByRole("heading", { name: "Your link is ready" })).toBeVisible({ timeout: 15_000 });
    await check(page, "create: result after a slow upload");
    // The result starts at the top of the page.
    expect(await page.evaluate(() => window.scrollY)).toBe(0);
  });

  test("respond: 'Sent' replaces a scrolled form after a slow reply upload", async ({ page, browser }) => {
    const { respondLink } = await createRequest(page, "slow reply");
    const responder = await otherPage(browser);
    await slowUploads(responder, 1500);
    await responder.goto(respondLink);
    await pickFile(responder, "slow-reply.bin", testBytes(200_000, 32));
    await scrollToBottom(responder);
    await responder.getByRole("button", { name: "Encrypt and send" }).click();
    await expect(responder.getByText("Uploading encrypted file")).toBeVisible();
    await expect(responder.getByRole("heading", { name: "Sent" })).toBeVisible({ timeout: 15_000 });
    await check(responder, "respond: sent after a slow upload");
    await responder.context().close();
  });
});

test.describe("one-time open (M8) and WebCrypto (H4)", () => {
  test("a proxy's HTML 504 on open says the secret may have been opened, with no blind retry", async ({ page }) => {
    const s = await createSecret(page, OPEN, { text: "behind a proxy" });
    let posts = 0;
    await page.route(`**/api/secrets/${s.id}/open`, (route) => {
      posts++;
      return route.fulfill({ status: 504, contentType: "text/html", body: "<html><body>504 Gateway Time-out</body></html>" });
    });
    await openFresh(page, s.link);
    await page.getByRole("button", { name: "Reveal secret" }).click();
    await expect(page.getByText(/The secret may have been opened/)).toBeVisible();
    await expect(page.getByText(/temporarily unavailable/)).toHaveCount(0);
    await expect(page.getByRole("button", { name: "Try again" })).toHaveCount(0);
    await check(page, "open: proxy 504");
    expect(posts).toBe(1);
  });

  test("without WebCrypto nothing is opened: the page explains HTTPS and the link keeps working", async ({ page, browser }) => {
    const s = await createSecret(page, OPEN, { text: "needs https" });
    const p = await otherPage(browser);
    await withoutWebCrypto(p.context());
    let calls = 0;
    await p.route(`**/api/secrets/${s.id}**`, (route) => {
      calls++;
      return route.continue();
    });
    await p.goto(s.link);
    await expect(p.getByRole("heading", { name: "This page needs a secure (HTTPS) connection" })).toBeVisible();
    await expect(p.getByText(/any link you have still works/)).toBeVisible();
    await expect(p.getByRole("button", { name: "Reveal secret" })).toHaveCount(0);
    await check(p, "open: no WebCrypto");
    expect(calls).toBe(0);

    await p.goto(OPEN + "/");
    await expect(p.getByRole("heading", { name: "This page needs a secure (HTTPS) connection" })).toBeVisible();
    await check(p, "create: no WebCrypto");
    await p.context().close();

    // The one-time secret survived.
    await openFresh(page, s.link);
    await page.getByRole("button", { name: "Reveal secret" }).click();
    await expect(page.getByLabel("Secret content")).toHaveText("needs https");
  });
});

test.describe("a reply whose file is still uploading (M6: fulfilling)", () => {
  test("responder: the request shows as taken, with the file on its way", async ({ page }) => {
    const { id, respondLink } = await createRequest(page, "fulfilling, responder view");
    await patchJson(page, `**/api/requests/${id}`, (j) => {
      j.status = "fulfilling";
    });
    await openFresh(page, respondLink);
    await expect(page.getByText("This request is closed")).toBeVisible();
    await expect(page.getByText(/their file is still uploading/)).toBeVisible();
    await expect(page.getByRole("button", { name: "Encrypt and send" })).toHaveCount(0);
    await check(page, "respond: fulfilling");
  });

  test("requester: the inbox says a reply is on its way, then opens it once it's there", async ({ page, browser }) => {
    const { id, respondLink, inboxLink } = await createRequest(page, "fulfilling, inbox view");
    await patchJson(page, `**/api/requests/${id}/response`, (j) => {
      j.status = "fulfilling";
      j.ephemeralPublicKey = null;
    });
    await openFresh(page, inboxLink);
    await expect(page.getByRole("heading", { name: "A reply is on its way" })).toBeVisible();
    await check(page, "inbox: fulfilling");

    const responder = await otherPage(browser);
    await responder.goto(respondLink);
    await responder.getByLabel("Secret", { exact: true }).fill("arrived");
    await responder.getByRole("button", { name: "Encrypt and send" }).click();
    await expect(responder.getByRole("heading", { name: "Sent" })).toBeVisible();
    await responder.context().close();

    await page.unroute(`**/api/requests/${id}/response`);
    await page.getByRole("button", { name: "Check now" }).click();
    await page.getByRole("button", { name: "Reveal reply" }).click();
    await expect(page.getByLabel("Secret content")).toHaveText("arrived");
  });

  test("request list: the phase reads 'Reply uploading'", async ({ page }) => {
    const { id } = await createRequest(page, "fulfilling, list view");
    await patchJson(page, `**/api/requests/${id}/response`, (j) => {
      j.status = "fulfilling";
    });
    await openFresh(page, OPEN + "/request");
    const row = page.getByRole("listitem", { name: "fulfilling, list view" });
    await expect(row.getByText("Reply uploading", { exact: true })).toBeVisible();
    await expect(row.getByText("A reply's file is still uploading")).toBeVisible();
    await check(page, "request list: fulfilling");
  });
});

test.describe("sign-out (M7)", () => {
  test("a session the server couldn't revoke everywhere is pointed out after sign-out", async ({ page }) => {
    await login(page, uniqueEmail("unrevoked"));
    await expect(page.getByRole("button", { name: "Sign out" })).toBeVisible();
    await page.route(`${SSO}/auth/logout`, async (route) => {
      const res = await route.fetch();
      await route.fulfill({ response: res, json: { ...((await res.json()) as object), revoked: false } });
    });
    await page.getByRole("button", { name: "Sign out" }).click();
    await expect(page.getByText("Signed out on this device only")).toBeVisible();
    await expect(page.getByText(/couldn't end the session everywhere/)).toBeVisible();
    await check(page, "after sign-out: revocation failed");
    await page.getByRole("button", { name: "Dismiss" }).click();
    await expect(page.getByText("Signed out on this device only")).toHaveCount(0);
    // Shown once: not again on the next page.
    await page.reload();
    await expect(page.getByRole("link", { name: "Sign in" }).first()).toBeVisible();
    await expect(page.getByText("Signed out on this device only")).toHaveCount(0);
  });

  test("no notice when the server revoked the session", async ({ page }) => {
    await login(page, uniqueEmail("revoked"));
    await page.getByRole("button", { name: "Sign out" }).click();
    await expect(page.getByRole("link", { name: "Sign in" }).first()).toBeVisible();
    await page.waitForTimeout(300);
    await expect(page.getByText("Signed out on this device only")).toHaveCount(0);
  });
});

test.describe("German", () => {
  test.use({ locale: "de-DE" });

  test("the new messages wrap without overflow or shifts", async ({ page, browser }) => {
    // No WebCrypto.
    const p = await otherPage(browser, { locale: "de-DE" });
    await withoutWebCrypto(p.context());
    await p.goto(OPEN + "/");
    await expect(p.getByRole("heading", { name: "Diese Seite braucht eine sichere (HTTPS-)Verbindung" })).toBeVisible();
    await check(p, "de: no WebCrypto");
    await p.context().close();

    // A reply still uploading, both sides.
    const { id, respondLink, inboxLink } = await createRequest(page, "Datei bitte", "de");
    await patchJson(page, `**/api/requests/${id}**`, (j) => {
      j.status = "fulfilling";
      if ("ephemeralPublicKey" in j) j.ephemeralPublicKey = null;
    });
    await openFresh(page, inboxLink);
    await expect(page.getByRole("heading", { name: "Eine Antwort ist unterwegs" })).toBeVisible();
    await check(page, "de: inbox fulfilling");
    await openFresh(page, respondLink);
    await expect(page.getByText(/die Datei wird noch hochgeladen/)).toBeVisible();
    await check(page, "de: respond fulfilling");

    // Upload waiting for an earlier attempt, then too slow.
    await page.unroute(`**/api/requests/${id}**`);
    let n = 0;
    await page.route("**/api/secrets/*/file", (route) => {
      if (route.request().method() !== "PUT") return route.continue();
      n++;
      return n === 1 ? apiError(409, "upload_in_progress", { "Retry-After": "1" })(route) : apiError(408, "too_slow")(route);
    });
    await openFresh(page, OPEN + "/");
    await page.getByRole("tab", { name: "Datei" }).click();
    await page.locator('input[type="file"]').setInputFiles({ name: "langsam.bin", mimeType: "application/octet-stream", buffer: testBytes(40_000, 8) });
    await page.getByRole("button", { name: "Verschlüsseln und Link erstellen" }).click();
    await expect(page.getByText("Warten, bis der vorige Versuch beendet ist")).toBeVisible();
    await expect(page.getByRole("alert")).toContainText("Verbindung war zu langsam");
    await check(page, "de: upload too slow");
  });

  test("sign-out notice", async ({ page }) => {
    await login(page, uniqueEmail("abgemeldet"));
    await page.route(`${SSO}/auth/logout`, async (route) => {
      const res = await route.fetch();
      await route.fulfill({ response: res, json: { ...((await res.json()) as object), revoked: false } });
    });
    await page.getByRole("button", { name: "Abmelden" }).click();
    await expect(page.getByText("Nur auf diesem Gerät abgemeldet")).toBeVisible();
    await check(page, "de: sign-out notice");
  });
});
