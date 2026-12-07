/**
 * Zero layout shift when the server is slow. Every answer below is held back by SLOW_MS, well past
 * the 500 ms after a click during which CLS forgives shifts ("recent input"): whatever appears or
 * changes when the answer lands (an error, a notice, a status, the next view) must have had its
 * space reserved. Runs on desktop and the phone/tablet projects, in English and German (the
 * longer German texts wrap differently on a 320 px phone).
 *
 * The same flows also check where focus lands after the main actions (it must never fall to
 * <body>), and that a quota error from the server is explained.
 */
import type { Browser, Page } from "@playwright/test";
import { OPEN, createSecret, expect, login, openFresh, test, uniqueEmail } from "./fixtures";
import { CLS_BUDGET, layoutShifts, recordLayoutShifts, resetLayoutShifts } from "./layout-shift";
import { apiError } from "./route-helpers";

const SLOW_MS = 900;

/** Holds back the server's answer to matching requests (optionally one method only) by SLOW_MS. */
async function slow(page: Page, url: string, method?: string) {
  await page.route(url, async (route) => {
    if (method && route.request().method() !== method) return route.fallback();
    await new Promise((r) => setTimeout(r, SLOW_MS));
    await route.fallback().catch(() => undefined); // the page may be gone by now
  });
}

async function expectStable(page: Page, label: string) {
  await page.waitForTimeout(400);
  const { total, entries } = await layoutShifts(page);
  console.log(`[cls-slow] ${test.info().project.name} ${label}: ${total.toFixed(4)}`);
  expect(total, `layout shifts on ${label}:\n${JSON.stringify(entries, null, 1)}`).toBeLessThan(CLS_BUDGET);
}

const STRINGS = {
  en: {
    locale: "en-US",
    secret: "Secret",
    password: "Password",
    usePassword: /Require a password/,
    multiView: /Delete after the first view/,
    create: "Encrypt and create link",
    ready: "Your link is ready",
    secretLink: "Secret link",
    reveal: "Reveal secret",
    tryAgain: "Try again",
    wrongPassword: "isn't right",
    here: "Here's your secret",
    content: "Secret content",
    send: "Encrypt and send",
    sent: "Sent",
    quota: "usage limit",
    receipts: "Receipts in this browser",
    pending: "Not opened yet",
    need: "What do you need?",
    inbox: "Request inbox",
    noReply: "No reply yet",
    newRequest: "Make a new request",
    requestLink: "Link to send",
    createRequest: "Create request link",
    requestReady: "Your request is ready",
    signInCreate: "Sign in to create secrets",
    signInRequest: "Sign in to request secrets",
    deleteNow: "Delete secret now",
    deleteSecret: "Delete secret",
  },
  de: {
    locale: "de-DE",
    secret: "Geheimnis",
    password: "Passwort",
    usePassword: /Passwort verlangen/,
    multiView: /Nach dem ersten Aufruf löschen/,
    create: "Verschlüsseln und Link erstellen",
    ready: "Ihr Link ist fertig",
    secretLink: "Geheimer Link",
    reveal: "Geheimnis anzeigen",
    tryAgain: "Erneut versuchen",
    wrongPassword: "nicht richtig",
    here: "Hier ist Ihr Geheimnis",
    content: "Inhalt des Geheimnisses",
    send: "Verschlüsseln und senden",
    sent: "Gesendet",
    quota: "Nutzungslimit",
    receipts: "Lesebestätigungen in diesem Browser",
    pending: "Noch nicht geöffnet",
    need: "Was benötigen Sie?",
    inbox: "Posteingang der Anfrage",
    noReply: "Noch keine Antwort",
    newRequest: "Neue Anfrage erstellen",
    requestLink: "Zu versendender Link",
    createRequest: "Anfrage-Link erstellen",
    signInCreate: "Melden Sie sich an, um Geheimnisse zu erstellen",
    signInRequest: "Melden Sie sich an, um Geheimnisse anzufragen",
    requestReady: "Ihre Anfrage ist bereit",
    deleteNow: "Geheimnis jetzt löschen",
    deleteSecret: "Geheimnis löschen",
  },
} as const;

/** A secret made in a separate English page, so the page under test starts on the link. */
async function makeSecret(browser: Browser, o: { password?: string; multiView?: boolean } = {}) {
  const ctx = await browser.newContext({ locale: "en-US" });
  const s = await createSecret(await ctx.newPage(), OPEN, { text: "slow but steady", ...o });
  await ctx.close();
  return s;
}

/** A request link made in a separate English page. */
async function makeRequest(browser: Browser) {
  const ctx = await browser.newContext({ locale: "en-US" });
  const p = await ctx.newPage();
  await p.goto(OPEN + "/request");
  await p.getByLabel("What do you need?").fill("slow reply please");
  await p.getByRole("button", { name: "Create request link" }).click();
  const link = await p.getByLabel("Link to send").inputValue();
  await ctx.close();
  return link;
}

for (const lang of ["en", "de"] as const) {
  const L = STRINGS[lang];

  test.describe(`slow server, no layout shifts (${lang})`, () => {
    test.use({ locale: L.locale });
    test.beforeEach(async ({ page }) => {
      await recordLayoutShifts(page);
    });

    for (const multiView of [false, true]) {
      test(`open a ${multiView ? "multi-view" : "one-time"} secret: wrong password, then the secret`, async ({ page, browser }) => {
        const s = await makeSecret(browser, { password: "right", multiView });
        await slow(page, "**/api/secrets/*/open", "POST");
        await openFresh(page, s.link);
        const password = page.getByLabel(L.password, { exact: true });
        await expect(password).toBeVisible();
        await expectStable(page, `${lang} open: sealed`);

        await password.fill("wrong");
        await page.getByRole("button", { name: L.reveal }).click();
        await expect(page.getByRole("alert")).toContainText(L.wrongPassword, { timeout: 30_000 });
        await expectStable(page, `${lang} open: wrong password (multiView=${multiView})`);
        // The clicked button was disabled while checking: focus goes to the field to correct.
        await expect(password).toBeFocused();

        // The same mistake again: still nothing moves, and focus stays put.
        await page.getByRole("button", { name: L.tryAgain }).click();
        await expect(page.getByRole("button", { name: L.tryAgain })).toBeEnabled({ timeout: 30_000 });
        await expect(page.getByRole("alert")).toContainText(L.wrongPassword);
        await expectStable(page, `${lang} open: wrong password again`);

        await password.fill("right");
        await page.getByRole("button", { name: L.tryAgain }).click();
        await expect(page.getByLabel(L.content)).toHaveText("slow but steady", { timeout: 30_000 });
        await expectStable(page, `${lang} open: revealed`);
        await expect(page.getByRole("heading", { name: L.here })).toBeFocused();
      });
    }

    test("open a one-time secret without password: the secret", async ({ page, browser }) => {
      const s = await makeSecret(browser);
      await slow(page, "**/api/secrets/*/open", "POST");
      await openFresh(page, s.link);
      await expect(page.getByRole("button", { name: L.reveal })).toBeVisible();
      await expectStable(page, `${lang} open (no password): sealed`);
      await page.getByRole("button", { name: L.reveal }).click();
      await expect(page.getByLabel(L.content)).toHaveText("slow but steady", { timeout: 30_000 });
      await expectStable(page, `${lang} open (no password): revealed`);
      await expect(page.getByRole("heading", { name: L.here })).toBeFocused();
    });

    test("create: the link is ready", async ({ page }) => {
      await slow(page, "**/api/secrets", "POST");
      await page.goto(OPEN + "/");
      await page.getByLabel(L.secret, { exact: true }).fill("created slowly");
      await page.getByRole("switch", { name: L.usePassword }).check();
      await page.getByLabel(L.password, { exact: true }).fill("pw");
      await resetLayoutShifts(page);
      await page.getByRole("button", { name: L.create }).click();
      const ready = page.getByRole("heading", { name: L.ready });
      await expect(ready).toBeVisible({ timeout: 30_000 });
      await expectStable(page, `${lang} create: result`);
      await expect(ready).toBeFocused();
      await page.keyboard.press("Tab");
      await expect(page.getByLabel(L.secretLink)).toBeFocused();
    });

    test("create: the server refuses (quota_exceeded), and says why", async ({ page }) => {
      await page.route("**/api/secrets", async (route) => {
        if (route.request().method() !== "POST") return route.fallback();
        await new Promise((r) => setTimeout(r, SLOW_MS));
        await apiError(429, "quota_exceeded")(route).catch(() => undefined);
      });
      await page.goto(OPEN + "/");
      await page.getByLabel(L.secret, { exact: true }).fill("over quota");
      await resetLayoutShifts(page);
      await page.getByRole("button", { name: L.create }).click();
      await expect(page.getByRole("alert")).toContainText(L.quota, { timeout: 30_000 });
      await expect(page.getByRole("alert")).not.toContainText("raw server English");
      await expectStable(page, `${lang} create: quota error`);
      // Nothing was created; the form stays as it was, ready to try again later.
      await expect(page.getByLabel(L.secret, { exact: true })).toHaveValue("over quota");
      await expect(page.getByRole("button", { name: L.create })).toBeEnabled();
    });

    // A session that expired while the form was open: the answer is a 401, shown as the sign-in
    // panel, which is taller than an error notice. Its space is reserved from the click on, so
    // nothing moves when it lands, not even the footer (below the fold, where CLS can't see it).
    for (const where of [
      { path: "/", field: L.secret, button: L.create, signIn: L.signInCreate, api: "**/api/secrets" },
      { path: "/request", field: L.need, button: L.createRequest, signIn: L.signInRequest, api: "**/api/requests" },
    ]) {
      test(`${where.path === "/" ? "create" : "request create"}: the session expired (401), sign-in panel`, async ({ page }) => {
        await login(page, uniqueEmail("expired-session"), where.path);
        await page.route(where.api, async (route) => {
          if (route.request().method() !== "POST") return route.fallback();
          await new Promise((r) => setTimeout(r, SLOW_MS));
          await apiError(401, "unauthorized")(route).catch(() => undefined);
        });
        await page.getByLabel(where.field, { exact: true }).fill("session expired meanwhile");
        await page.evaluate(() => window.scrollTo(0, document.documentElement.scrollHeight));
        const footerTop = () => page.locator("footer").evaluate((e) => Math.round(e.getBoundingClientRect().top + window.scrollY));
        await resetLayoutShifts(page);
        await page.getByRole("button", { name: where.button }).click();
        await page.waitForTimeout(300); // the slot is reserved by now; the answer is still pending
        const before = await footerTop();
        await expect(page.getByRole("heading", { name: where.signIn })).toBeVisible({ timeout: 30_000 });
        await expectStable(page, `${lang} ${where.path}: 401 sign-in panel`);
        expect(await footerTop(), "the footer stays put when the 401 lands").toBe(before);
      });
    }

    test("request reply: sent", async ({ page, browser }) => {
      const link = await makeRequest(browser);
      await slow(page, "**/api/requests/*/response", "POST");
      await openFresh(page, link);
      await expect(page.getByRole("button", { name: L.send })).toBeVisible();
      await expect(page.getByText("slow reply please")).toBeVisible();
      await expectStable(page, `${lang} respond: load`);
      await page.getByLabel(L.secret, { exact: true }).fill("the slow reply");
      await page.getByRole("button", { name: L.send }).click();
      const sent = page.getByRole("heading", { name: L.sent });
      await expect(sent).toBeVisible({ timeout: 30_000 });
      await expectStable(page, `${lang} respond: sent`);
      await expect(sent).toBeFocused();
    });

    test("request reply: the server refuses (quota_exceeded)", async ({ page, browser }) => {
      const link = await makeRequest(browser);
      await page.route("**/api/requests/*/response", async (route) => {
        await new Promise((r) => setTimeout(r, SLOW_MS));
        await apiError(429, "quota_exceeded")(route).catch(() => undefined);
      });
      await openFresh(page, link);
      await page.getByLabel(L.secret, { exact: true }).fill("the refused reply");
      await resetLayoutShifts(page);
      await page.getByRole("button", { name: L.send }).click();
      await expect(page.getByRole("alert")).toContainText(L.quota, { timeout: 30_000 });
      await expectStable(page, `${lang} respond: quota error`);
    });

    for (const outcome of ["created", "quota_exceeded"] as const) {
      test(`request create: ${outcome}`, async ({ page }) => {
        if (outcome === "created") await slow(page, "**/api/requests", "POST");
        else
          await page.route("**/api/requests", async (route) => {
            if (route.request().method() !== "POST") return route.fallback();
            await new Promise((r) => setTimeout(r, SLOW_MS));
            await apiError(429, "quota_exceeded")(route).catch(() => undefined);
          });
        await page.goto(OPEN + "/request");
        await page.getByLabel(L.need).fill(`slow request ${outcome}`);
        await resetLayoutShifts(page);
        await page.getByRole("button", { name: L.createRequest }).click();
        if (outcome === "created") {
          const ready = page.getByRole("heading", { name: L.requestReady });
          await expect(ready).toBeVisible({ timeout: 30_000 });
          await expectStable(page, `${lang} request create: ready`);
          await expect(ready).toBeFocused();
        } else {
          await expect(page.getByRole("alert")).toContainText(L.quota, { timeout: 30_000 });
          await expectStable(page, `${lang} request create: quota error`);
        }
      });
    }

    test("receipts: statuses of several tracked secrets", async ({ page }) => {
      for (const text of ["first", "second", "third"]) {
        await page.goto(OPEN + "/");
        await page.getByLabel(L.secret, { exact: true }).fill(text);
        await page.getByRole("button", { name: L.create }).click();
        await expect(page.getByRole("heading", { name: L.ready })).toBeVisible({ timeout: 30_000 });
      }
      await slow(page, "**/api/receipts", "GET");
      await openFresh(page, OPEN + "/receipts");
      await expect(page.getByRole("heading", { name: L.receipts })).toBeVisible();
      await expect(page.locator(".pill-pending")).toHaveCount(3, { timeout: 30_000 });
      await expect(page.locator(".pill-pending").first()).toContainText(L.pending);
      await expectStable(page, `${lang} receipts: list`);
    });

    test("request inbox: status", async ({ page }) => {
      await page.goto(OPEN + "/request");
      await page.getByLabel(L.need).fill("slow inbox");
      await page.getByRole("button", { name: L.createRequest }).click();
      await expect(page.getByRole("heading", { name: L.requestReady })).toBeVisible({ timeout: 30_000 });
      const id = new URL(await page.getByLabel(L.requestLink).inputValue()).pathname.split("/").pop()!;
      await slow(page, `**/api/requests/${id}/response`, "GET");
      await openFresh(page, `${OPEN}/inbox/${id}`);
      await expect(page.getByRole("heading", { name: L.inbox })).toBeVisible();
      await expect(page.getByRole("heading", { name: L.noReply })).toBeVisible({ timeout: 30_000 });
      await expect(page.getByRole("link", { name: L.newRequest })).toBeVisible();
      await expectStable(page, `${lang} inbox: load`);
    });

    test("receipt page: status", async ({ page, browser }) => {
      const s = await makeSecret(browser);
      await slow(page, "**/api/receipts", "GET");
      await openFresh(page, s.trackingLink!);
      await expect(page.getByText(L.pending).first()).toBeVisible({ timeout: 30_000 });
      await expectStable(page, `${lang} receipt: load`);

      // Deleting answers late too (and the page reloads the receipt afterwards).
      await slow(page, "**/api/receipts", "DELETE");
      await page.getByRole("button", { name: L.deleteNow }).click();
      await page.getByRole("button", { name: L.deleteSecret, exact: true }).click();
      await expect(page.locator(".pill-revoked")).toBeVisible({ timeout: 30_000 });
      await expectStable(page, `${lang} receipt: deleted`);
      // The confirmation is gone: focus moved to the receipt's heading instead of <body>.
      await expect(page.locator(".panel-head h2")).toBeFocused();
    });
  });
}
