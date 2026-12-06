/**
 * W4: the main flows in German (desktop and the phone/tablet projects), with no horizontal
 * overflow and no layout shifts; switching languages keeps form input and moves nothing; the
 * switcher honours ui.languageSwitcher; <html lang> follows the language.
 */
import type { Browser, Page } from "@playwright/test";
import { readFileSync } from "node:fs";
import { OPEN, expect, openFresh, test, testBytes } from "./fixtures";
import { CLS_BUDGET, layoutShifts, recordLayoutShifts } from "./layout-shift";
import { patchConfig } from "./route-helpers";
import { checkScreen } from "./screen-checks";

const touch = () => !!test.info().project.use.hasTouch;

async function check(page: Page, label: string) {
  await page.waitForTimeout(300);
  const { total, entries } = await layoutShifts(page);
  expect(total, `layout shifts on ${label}:\n${JSON.stringify(entries, null, 1)}`).toBeLessThan(CLS_BUDGET);
  await checkScreen(page, label, touch());
}

async function germanPage(browser: Browser) {
  const p = await (await browser.newContext({ ...test.info().project.use, locale: "de-DE" })).newPage();
  await recordLayoutShifts(p);
  return p;
}

test.describe("German (navigator.languages = de-DE)", () => {
  test.use({ locale: "de-DE" });
  test.beforeEach(async ({ page }) => {
    await recordLayoutShifts(page);
  });

  test("text secret with password: create, open, reveal", async ({ page, browser }) => {
    await page.goto(OPEN + "/");
    await expect(page.locator("html")).toHaveAttribute("lang", "de");
    await expect(page.getByRole("heading", { name: "Geheimnisse sicher teilen" })).toBeVisible();
    await expect(page.getByRole("navigation", { name: "Hauptmenü" }).getByRole("link", { name: "Teilen" })).toBeVisible();
    await check(page, "de: create");
    await page.getByLabel("Geheimnis", { exact: true }).fill("streng geheim");
    await page.getByRole("switch", { name: /Passwort verlangen/ }).check();
    await page.getByLabel("Passwort", { exact: true }).fill("pw");
    await check(page, "de: create filled");
    await page.getByRole("button", { name: "Verschlüsseln und Link erstellen" }).click();
    await expect(page.getByRole("heading", { name: "Ihr Link ist fertig" })).toBeVisible();
    await check(page, "de: created");
    const link = await page.getByLabel("Geheimer Link").inputValue();

    const r = await germanPage(browser);
    await r.goto(link);
    await expect(r.getByRole("heading", { name: "Ein verschlüsseltes Geheimnis wartet auf Sie" })).toBeVisible();
    await expect(r.getByText("Nur einmal", { exact: true }).first()).toBeVisible();
    await expect(r.getByText(/^in \d+ (Stunden|Tagen|Tag)|^morgen/)).toBeVisible();
    await check(r, "de: sealed");
    await r.getByLabel("Passwort", { exact: true }).fill("falsch");
    await r.getByRole("button", { name: "Geheimnis anzeigen" }).click();
    await expect(r.getByRole("alert")).toContainText("Das Passwort ist nicht richtig");
    await check(r, "de: wrong password");
    await r.getByLabel("Passwort", { exact: true }).fill("pw");
    await r.getByRole("button", { name: "Erneut versuchen" }).click();
    await expect(r.getByLabel("Inhalt des Geheimnisses")).toHaveText("streng geheim");
    await check(r, "de: revealed");
    await openFresh(r, link);
    await expect(r.getByRole("heading", { name: "Dieses Geheimnis ist nicht verfügbar" })).toBeVisible();
    await check(r, "de: gone");
    await r.context().close();
  });

  test("file: create and download, sizes in German", async ({ page, browser }) => {
    const data = testBytes(1_572_864, 5); // 1.5 MiB → "1,5 MB"
    await page.goto(OPEN + "/");
    await page.getByRole("tab", { name: "Datei" }).click();
    await page.locator('input[type="file"]').setInputFiles({ name: "Quartalsbericht-endgültig-überarbeitet.pdf", mimeType: "application/pdf", buffer: data });
    await expect(page.getByText("1,5 MB").first()).toBeVisible();
    await check(page, "de: file chosen");
    await page.getByRole("button", { name: "Verschlüsseln und Link erstellen" }).click();
    await expect(page.getByRole("heading", { name: "Ihr Link ist fertig" })).toBeVisible({ timeout: 30_000 });
    const link = await page.getByLabel("Geheimer Link").inputValue();

    const r = await germanPage(browser);
    await r.goto(link);
    await expect(r.getByText("Größe")).toBeVisible();
    await check(r, "de: file sealed");
    const dl = r.waitForEvent("download");
    await r.getByRole("button", { name: "Anzeigen und herunterladen" }).click();
    expect(Buffer.compare(readFileSync((await (await dl).path())!), data)).toBe(0);
    await expect(r.getByRole("heading", { name: "Ihre Datei ist bereit" })).toBeVisible();
    await check(r, "de: file downloaded");
    await r.context().close();
  });

  test("request: create, respond, read the reply", async ({ page, browser }) => {
    await page.goto(OPEN + "/request");
    await expect(page.getByRole("heading", { name: "Geheimnis anfragen" })).toBeVisible();
    await check(page, "de: request form");
    await page.getByLabel("Was benötigen Sie?").fill("Das WLAN-Passwort für den Besprechungsraum im Erdgeschoss");
    await page.getByRole("button", { name: "Anfrage-Link erstellen" }).click();
    const link = await page.getByLabel("Zu versendender Link").inputValue();
    await check(page, "de: request created");

    const r = await germanPage(browser);
    await r.goto(link);
    await expect(r.getByText("Das WLAN-Passwort für den Besprechungsraum im Erdgeschoss")).toBeVisible();
    await check(r, "de: respond");
    await r.getByLabel("Geheimnis", { exact: true }).fill("hunter2");
    await r.getByRole("button", { name: "Verschlüsseln und senden" }).click();
    await expect(r.getByRole("heading", { name: "Gesendet" })).toBeVisible();
    await check(r, "de: sent");
    await r.context().close();

    await page.getByRole("link", { name: "Posteingang öffnen" }).click();
    await page.getByRole("button", { name: "Antwort anzeigen" }).click();
    await expect(page.getByLabel("Inhalt des Geheimnisses")).toHaveText("hunter2");
    await check(page, "de: inbox");
    await page.goto(OPEN + "/request");
    await check(page, "de: request list");
  });

  test("receipts, tracking page and help", async ({ page }) => {
    await page.goto(OPEN + "/");
    await page.getByLabel("Geheimnis", { exact: true }).fill("mit Lesebestätigung");
    await page.getByRole("button", { name: "Verschlüsseln und Link erstellen" }).click();
    const tracking = await page.getByLabel("Tracking-Link").inputValue();
    await openFresh(page, tracking);
    await expect(page.getByText("Noch nicht geöffnet").first()).toBeVisible();
    await expect(page.getByRole("button", { name: "Geheimnis jetzt löschen" })).toBeVisible();
    await check(page, "de: tracking page");
    await openFresh(page, OPEN + "/receipts");
    await expect(page.getByRole("heading", { name: "Lesebestätigungen in diesem Browser" })).toBeVisible();
    await check(page, "de: receipts");
    await openFresh(page, OPEN + "/help");
    await expect(page.getByRole("heading", { name: /So funktioniert/ })).toBeVisible();
    await check(page, "de: help");
  });
});

test.describe("language switcher", () => {
  test("switching keeps what was typed, moves nothing, persists, and sets <html lang>", async ({ page }) => {
    await recordLayoutShifts(page);
    await page.goto(OPEN + "/");
    await expect(page.locator("html")).toHaveAttribute("lang", "en");
    await page.getByLabel("Secret", { exact: true }).fill("don't lose me");
    await page.getByRole("switch", { name: /Require a password/ }).check();
    await page.getByLabel("Password", { exact: true }).fill("pw");
    const group = page.getByRole("group", { name: "Language" });
    // Document coordinates: clicking may scroll the footer into view.
    const box = (sel: string) =>
      page.locator(sel).evaluate((el) => {
        const r = el.getBoundingClientRect();
        return { x: r.x + scrollX, y: r.y + scrollY, w: r.width, h: r.height };
      });
    const before = await box(".lang-switcher");
    await group.getByRole("button", { name: "Deutsch" }).click();
    await expect(page.locator("html")).toHaveAttribute("lang", "de");
    await expect(page.getByRole("heading", { name: "Geheimnisse sicher teilen" })).toBeVisible();
    await expect(page.getByLabel("Geheimnis", { exact: true })).toHaveValue("don't lose me");
    await expect(page.getByRole("switch", { name: /Passwort verlangen/ })).toBeChecked();
    await expect(page.getByLabel("Passwort", { exact: true })).toHaveValue("pw");
    const sprache = page.getByRole("group", { name: "Sprache" });
    await expect(sprache.getByRole("button", { name: "Deutsch" })).toHaveAttribute("aria-pressed", "true");
    // Longer German text above may push the footer down as a whole (that's part of the switch,
    // excluded from CLS as input-driven), but the switcher keeps its size and horizontal place.
    const after = await box(".lang-switcher");
    expect({ x: after.x, w: after.w, h: after.h }, "the switcher itself doesn't move sideways or resize").toEqual({
      x: before.x,
      w: before.w,
      h: before.h,
    });
    // Nothing shifts once the switch (user input) is over.
    await page.waitForTimeout(600);
    const { total, entries } = await layoutShifts(page);
    expect(total, JSON.stringify(entries)).toBeLessThan(CLS_BUDGET);
    await checkScreen(page, "after switching to German", !!test.info().project.use.hasTouch);

    await page.reload();
    await expect(page.locator("html")).toHaveAttribute("lang", "de");
    await page.getByRole("group", { name: "Sprache" }).getByRole("button", { name: "English" }).click();
    await expect(page.getByRole("heading", { name: "Share a secret safely" })).toBeVisible();
    await expect(page.locator("html")).toHaveAttribute("lang", "en");
  });

  test("ui.languageSwitcher = false hides it and ignores a saved choice", async ({ page }) => {
    await page.addInitScript(() => localStorage.setItem("hush:lang", "de"));
    await patchConfig(page, (c) => {
      (c.ui as Record<string, unknown>).languageSwitcher = false;
    });
    await page.goto(OPEN + "/");
    await expect(page.getByRole("heading", { name: "Share a secret safely" })).toBeVisible();
    await expect(page.locator("html")).toHaveAttribute("lang", "en");
    await expect(page.getByRole("group", { name: /Language|Sprache/ })).toHaveCount(0);
  });
});
