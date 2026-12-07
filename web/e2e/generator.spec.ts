/**
 * Password generator (DESIGN §4.13): "Generate password" for the secret text and "Generate" for
 * the link password, on desktop and in the phone and tablet projects. The passphrase word list
 * is a separate file, fetched on demand as data with Subresource Integrity (under Hush's
 * Integrity-Policy), also from a separately hosted UI and from an asset origin (CORS); a
 * tampered file is refused, a stalled one times out and can be retried. Nothing moves while
 * generating, opening the options, switching kinds, or waiting for the word list or its failure.
 */
import { createHash } from "node:crypto";
import type { Browser, Page, Route } from "@playwright/test";
import { ASSET_ORIGIN, ASSETS, OPEN, SPLIT_UI, expect, openFresh, test, VIOLATION_PREFIX } from "./fixtures";
import { CLS_BUDGET, layoutShifts, recordLayoutShifts, resetLayoutShifts } from "./layout-shift";
import { patchConfig } from "./route-helpers";
import { checkScreen, isTouch } from "./screen-checks";

const SYMBOLS = "!#$%&()*+,-./:;<=>?@[]^_{|}~";
const WORDLIST = /\/assets\/wordlist-[\w-]+\.txt$/;
const WORDLIST_ERROR = "The word list couldn't be loaded. Try again, or choose Characters.";

const secret = (page: Page) => page.getByLabel("Secret", { exact: true });
const press = async (page: Page, name: string | RegExp) => {
  const b = page.getByRole("button", { name, exact: typeof name === "string" });
  if (isTouch(test.info().project.use)) await b.tap();
  else await b.click();
};

async function expectStable(page: Page, label: string) {
  await page.waitForTimeout(400);
  const { total, entries } = await layoutShifts(page);
  console.log(`[cls] ${test.info().project.name} generator ${label}: ${total.toFixed(4)}`);
  expect(total, `layout shifts on ${label}:\n${JSON.stringify(entries, null, 1)}`).toBeLessThan(CLS_BUDGET);
}

/** Opens the options panel and picks a kind. */
async function chooseKind(page: Page, kind: "Characters" | "Passphrase") {
  const toggle = page.getByRole("button", { name: "Password options" }).first();
  if ((await toggle.getAttribute("aria-expanded")) !== "true") await toggle.click();
  await page.getByRole("radio", { name: kind }).first().click();
}

test.describe("password generator", () => {
  test("secret: generate, copy, create the link and open it", async ({ page, browser }) => {
    await page.context().grantPermissions(["clipboard-read", "clipboard-write"]);
    await page.goto(OPEN + "/");
    await expect(page.getByText("New passwords ≈ 129 bits")).toBeVisible();
    await expect(page.getByRole("button", { name: "Copy secret" })).toHaveCount(0);
    await press(page, "Generate password");
    await expect(secret(page)).toHaveValue(/^.{20}$/);
    await expect(page.getByText("Strength ≈ 129 bits")).toBeVisible();
    const pw = await secret(page).inputValue();
    await expect(page.getByRole("button", { name: "Generate password" })).toBeFocused();
    await expect(page.locator(".gen-live")).toHaveText("New password in the secret field. Strength about 129 bits.");
    await press(page, "Copy secret");
    await expect(page.getByRole("button", { name: "Copied" })).toBeVisible();
    expect(await page.evaluate(() => navigator.clipboard.readText())).toBe(pw);
    await checkScreen(page, "generated", isTouch(test.info().project.use));

    await press(page, "Encrypt and create link");
    await expect(page.getByRole("heading", { name: "Your link is ready" })).toBeVisible({ timeout: 30_000 });
    const link = await page.getByLabel("Secret link").inputValue();
    const other = await (await browser.newContext({ ...test.info().project.use })).newPage();
    await other.goto(link);
    await other.getByRole("button", { name: "Reveal secret" }).click();
    await expect(other.getByLabel("Secret content")).toHaveText(pw);
    await other.context().close();
  });

  test("typed text is only replaced after asking in the page", async ({ page }) => {
    let dialogs = 0;
    page.on("dialog", () => dialogs++);
    await page.goto(OPEN + "/");
    await secret(page).fill("my own words");
    await press(page, "Generate password");
    const question = page.getByRole("group", { name: "Replace your text with a new password?" });
    await expect(question).toBeVisible();
    await expect(question.getByRole("button", { name: "Replace" })).toBeFocused();
    await question.getByRole("button", { name: "Keep" }).click();
    await expect(secret(page)).toHaveValue("my own words");
    await expect(page.getByRole("button", { name: "Generate password" })).toBeFocused();
    await press(page, "Generate password");
    await question.getByRole("button", { name: "Replace" }).click();
    await expect(secret(page)).toHaveValue(/^.{20}$/);
    expect(dialogs).toBe(0);
  });

  test("keyboard only: options, kind, generate", async ({ page }) => {
    test.skip(isTouch(test.info().project.use), "keyboard flow on desktop");
    await page.goto(OPEN + "/");
    await secret(page).focus();
    await page.keyboard.press("Tab"); // Generate password
    await expect(page.getByRole("button", { name: "Generate password" })).toBeFocused();
    await page.keyboard.press("Tab"); // Copy is hidden and inert: next is Options
    await expect(page.getByRole("button", { name: "Password options" })).toBeFocused();
    await page.keyboard.press("Enter");
    await expect(page.getByRole("button", { name: "Password options" })).toHaveAttribute("aria-expanded", "true");
    await page.keyboard.press("Tab");
    await expect(page.getByRole("radio", { name: "Characters" })).toBeFocused();
    await page.keyboard.press("ArrowRight");
    await expect(page.getByRole("radio", { name: "Passphrase" })).toHaveAttribute("aria-checked", "true");
    await page.keyboard.press("Shift+Tab");
    await page.keyboard.press("Shift+Tab");
    await expect(page.getByRole("button", { name: "Generate password" })).toBeFocused();
    await page.keyboard.press("Enter");
    await expect(secret(page)).toHaveValue(/^[a-z-]+(-[a-z-]+){5}$/);
  });

  test("passphrase: the word list is a separate file, fetched on demand with integrity", async ({ page }) => {
    const chunks: string[] = [];
    page.on("request", (r) => {
      if (WORDLIST.test(new URL(r.url()).pathname)) {
        chunks.push(r.url());
        expect(r.resourceType(), "data, not a script").toBe("fetch");
      }
    });
    const res = await page.goto(OPEN + "/");
    expect(res!.headers()["integrity-policy"]).toBe("blocked-destinations=(script)");
    await expect(secret(page)).toBeVisible();
    await page.waitForLoadState("networkidle");
    expect(chunks, "not part of the first load").toEqual([]);

    await chooseKind(page, "Passphrase");
    await expect(page.getByText("New passwords ≈ 77 bits")).toBeVisible();
    await expect.poll(() => chunks.length).toBe(1);
    await page.getByLabel("Separator").selectOption({ label: "Space" });
    await page.getByRole("switch", { name: "Add a digit" }).click();
    await expect(page.getByText("New passwords ≈ 83 bits")).toBeVisible();
    await press(page, "Generate password");
    await expect(secret(page)).toHaveValue(/^[a-z-]+[0-9]?( [a-z-]+[0-9]?){5}$/);
    expect((await secret(page).inputValue()).replace(/[^0-9]/g, "")).toHaveLength(1);
    await checkScreen(page, "passphrase options", isTouch(test.info().project.use));

    // The bundle names the file and its SHA-384, and the file has exactly those bytes: the
    // CC BY attribution, then the words.
    const file = await page.request.get(chunks[0]!);
    expect(file.headers()["content-type"]).toBe("text/plain; charset=utf-8");
    const body = await file.body();
    expect(body.toString("utf8")).toMatch(
      /^# EFF Large Wordlist for Passphrases, by the Electronic Frontier Foundation \(EFF\)[^\n]*\n# Source: https:\/\/www\.eff\.org\/files\/2016\/07\/18\/eff_large_wordlist\.txt\n# License: Creative Commons Attribution 3\.0 United States \(CC BY 3\.0 US\)\n#\s+https:\/\/creativecommons\.org\/licenses\/by\/3\.0\/us\/\n(#[^\n]*\n)*abacus\n/,
    );
    const sri = "sha384-" + createHash("sha384").update(body).digest("base64");
    const html = await (await page.request.get(OPEN + "/")).text();
    const bundle = await (await page.request.get(OPEN + html.match(/\/assets\/index-[\w-]+\.js/)![0])).text();
    expect(bundle).toContain(sri);
    expect(bundle).toContain(new URL(chunks[0]!).pathname.split("/").pop());
    // fetch() with integrity, resolved against the bundle's own URL (so from an asset origin too).
    expect(bundle).toMatch(/fetch\(new URL\([\w$]+,import\.meta\.url\),\{integrity:/);
  });

  test("a tampered word list is refused", async ({ page, consoleErrors }) => {
    test.skip(isTouch(test.info().project.use), "once is enough");
    await page.route(WORDLIST, async (route) => {
      const res = await route.fetch();
      const text = (await res.text()).replace("\nabacus\n", "\naaaaaa\n");
      expect(text).toContain("\naaaaaa\n");
      await route.fulfill({ response: res, body: text });
    });
    await page.goto(OPEN + "/");
    await chooseKind(page, "Passphrase");
    await press(page, "Generate password");
    await expect(page.getByRole("alert")).toHaveText(WORDLIST_ERROR);
    await expect(secret(page)).toHaveValue("");
    // Chrome reports the failed integrity check; that refusal is the point here.
    const integrity = (e: string) => !e.includes(VIOLATION_PREFIX) && /integrity/i.test(e);
    await expect.poll(() => consoleErrors.some(integrity)).toBe(true);
    for (let i = consoleErrors.length - 1; i >= 0; i--) if (integrity(consoleErrors[i]!)) consoleErrors.splice(i, 1);
  });

  test("separately hosted UI: the word list loads from the static host", async ({ page }) => {
    test.skip(isTouch(test.info().project.use), "once is enough");
    await page.goto(SPLIT_UI + "/");
    await chooseKind(page, "Passphrase");
    await press(page, "Generate password");
    await expect(secret(page)).toHaveValue(/^[a-z-]+(-[a-z-]+){5}$/);
  });

  test("asset origin (http.assets_url): the word list is fetched from there, with CORS", async ({ page }) => {
    test.skip(isTouch(test.info().project.use), "once is enough");
    const fetched: { url: string; allow?: string }[] = [];
    page.on("response", (r) => {
      if (WORDLIST.test(new URL(r.url()).pathname)) fetched.push({ url: r.url(), allow: r.headers()["access-control-allow-origin"] });
    });
    const res = await page.goto(ASSETS + "/");
    expect(res!.headers()["content-security-policy"]).toContain(`connect-src 'self' ${ASSET_ORIGIN};`);
    await chooseKind(page, "Passphrase");
    await press(page, "Generate password");
    await expect(secret(page)).toHaveValue(/^[a-z-]+(-[a-z-]+){5}$/);
    // One cross-origin CORS request (no violation reported: connect-src allows it). The asset
    // origin answers Access-Control-Allow-Origin only to a request with this page's Origin, as
    // examples/asset-origin configures it.
    expect(fetched).toEqual([{ url: expect.stringMatching(/^http:\/\/127\.0\.0\.1:18419\/hush\/assets\/wordlist-/), allow: ASSETS }]);
  });

  test("a word list that never answers times out, says so, and Generate tries again", async ({ page }) => {
    // Fake timers: the 20 s timeout passes at once.
    await page.clock.install();
    const held: Route[] = [];
    await page.route(WORDLIST, async (route) => {
      if (held.length === 0) held.push(route); // the first request never gets an answer
      else await route.continue();
    });
    await page.goto(OPEN + "/");
    await chooseKind(page, "Passphrase");
    await expect.poll(() => held.length).toBe(1); // the prefetch on choosing the kind
    await press(page, "Generate password");
    await expect(page.getByText("Loading the word list…")).toBeVisible();
    await page.clock.runFor(20_000);
    await expect(page.getByRole("alert")).toHaveText(WORDLIST_ERROR);
    await expect(secret(page)).toHaveValue("");
    await press(page, "Generate password");
    await expect(secret(page)).toHaveValue(/^[a-z-]+(-[a-z-]+){5}$/);
    await expect(page.getByRole("alert")).toHaveCount(0);
  });

  test("no layout shift when the word list fails (390 px, English and German)", async ({ browser }) => {
    const touch = isTouch(test.info().project.use);
    for (const locale of ["en-US", "de-DE"]) {
      await failedWordlistIsStable(browser, locale, touch);
    }
  });

  test("link password: generate fills it, shows it and offers Copy", async ({ page, browser }) => {
    await page.goto(OPEN + "/");
    await secret(page).fill("needs a password");
    await page.getByRole("switch", { name: /Require a password/ }).click();
    const pw = page.getByLabel("Password", { exact: true });
    await expect(pw).toHaveAttribute("type", "password");
    await press(page, "Generate a link password");
    await expect(pw).toHaveAttribute("type", "text");
    await expect(pw).toHaveValue(/^.{20}$/);
    await expect(page.getByRole("button", { name: "Copy password" })).toBeVisible();
    await expect(secret(page)).toHaveValue("needs a password");
    await checkScreen(page, "link password generated", isTouch(test.info().project.use));
    const linkPw = await pw.inputValue();

    await press(page, "Encrypt and create link");
    await expect(page.getByRole("heading", { name: "Your link is ready" })).toBeVisible({ timeout: 30_000 });
    const link = await page.getByLabel("Secret link").inputValue();
    const other = await (await browser.newContext({ ...test.info().project.use })).newPage();
    await other.goto(link);
    await other.getByLabel("Password", { exact: true }).fill(linkPw);
    await other.getByRole("button", { name: "Reveal secret" }).click();
    await expect(other.getByLabel("Secret content")).toHaveText("needs a password");
    await other.context().close();
  });

  test("no layout shift: generating, options, kinds, a slow word list, the question", async ({ page }) => {
    await recordLayoutShifts(page);
    // The word list arrives well after the click (outside the 500 ms input window).
    await page.route(WORDLIST, async (route) => {
      await new Promise((r) => setTimeout(r, 1500));
      await route.continue();
    });
    await page.goto(OPEN + "/");
    await expect(page.getByRole("button", { name: "Generate password" })).toBeVisible();
    await expectStable(page, "load");
    await press(page, "Generate password");
    await expect(secret(page)).toHaveValue(/^.{20}$/);
    await expectStable(page, "generated");
    await press(page, "Password options");
    await expect(page.getByRole("radio", { name: "Characters" })).toBeVisible();
    await resetLayoutShifts(page);
    await page.getByRole("radio", { name: "Passphrase" }).click();
    await press(page, "Generate password");
    await expect(page.getByText("Loading the word list…")).toBeVisible();
    await expect(secret(page)).toHaveValue(/^[a-z-]+(-[a-z-]+){5}$/, { timeout: 10_000 });
    await expectStable(page, "slow word list");
    await page.getByRole("radio", { name: "Characters" }).click();
    await secret(page).fill("typed");
    await press(page, "Generate password");
    await expect(page.getByRole("group", { name: /Replace your text/ })).toBeVisible();
    await expectStable(page, "question");
    await page.getByRole("button", { name: "Keep" }).click();
    await expectStable(page, "kept");
  });

  test("German: labels and hint, no overflow", async ({ browser }) => {
    const ctx = await browser.newContext({ ...test.info().project.use, locale: "de-DE" });
    const page = await ctx.newPage();
    await page.goto(OPEN + "/");
    await page.getByRole("button", { name: "Passwort-Optionen" }).click();
    await page.getByRole("radio", { name: "Passphrase" }).click();
    await expect(page.getByText(/Englische Wörter aus der großen EFF-Wortliste/)).toBeVisible();
    await expect(page.getByText("Neue Passwörter ≈ 77 Bit")).toBeVisible();
    await page.getByRole("button", { name: "Passwort erzeugen" }).click();
    await expect(page.getByLabel("Geheimnis", { exact: true })).toHaveValue(/^[a-z-]+(-[a-z-]+){5}$/);
    await page.getByRole("switch", { name: /Passwort verlangen/ }).click();
    await page.getByRole("button", { name: "Link-Passwort erzeugen" }).click();
    await checkScreen(page, "German generator", isTouch(test.info().project.use));
    await ctx.close();
  });

  test("characters: classes and look-alikes are honoured", async ({ page }) => {
    test.skip(isTouch(test.info().project.use), "logic, once");
    await page.goto(OPEN + "/");
    await chooseKind(page, "Characters");
    await page.getByLabel("Length").fill("64");
    await page.getByRole("switch", { name: "Symbols" }).click();
    await page.getByRole("switch", { name: "Avoid look-alikes" }).click();
    await press(page, "Generate password");
    const v = await secret(page).inputValue();
    expect(v).toHaveLength(64);
    expect([...v].filter((c) => SYMBOLS.includes(c) || "Il1|O0o".includes(c))).toEqual([]);
    // Remembered, without the value.
    const stored = await page.evaluate(() => localStorage.getItem("hush:generator"));
    expect(JSON.parse(stored!)).toMatchObject({ length: 64, symbols: false, avoidLookalikes: true });
    expect(stored).not.toContain(v);
    await openFresh(page, OPEN + "/");
    await page.getByRole("button", { name: "Password options" }).click();
    await expect(page.getByLabel("Length")).toHaveValue("64");
  });

  test("ui.passwordGenerator: false hides it", async ({ page }) => {
    await patchConfig(page, (c) => {
      (c.ui as Record<string, unknown>).passwordGenerator = false;
    });
    await page.goto(OPEN + "/");
    await expect(secret(page)).toBeVisible();
    await page.getByRole("switch", { name: /Require a password/ }).click();
    await expect(page.getByLabel("Password", { exact: true })).toBeVisible();
    await expect(page.getByRole("button", { name: /Generate/ })).toHaveCount(0);
  });
});

/**
 * The status line reserves the word list error at its own (bolder) weight: when the load fails
 * well after the click (outside CLS's input window), nothing moves. At 390 px, and at the
 * phone and tablet projects' own widths.
 */
async function failedWordlistIsStable(browser: Browser, locale: string, touch: boolean) {
  const use = test.info().project.use;
  const viewport = touch ? use.viewport! : { width: 390, height: 844 };
  const ctx = await browser.newContext({ ...use, viewport, locale });
  const page = await ctx.newPage();
  await recordLayoutShifts(page);
  await page.route(WORDLIST, async (route) => {
    await new Promise((r) => setTimeout(r, 1500));
    await route.abort();
  });
  const de = locale.startsWith("de");
  await page.goto(OPEN + "/");
  await page.getByRole("button", { name: de ? "Passwort-Optionen" : "Password options" }).click();
  await page.getByRole("radio", { name: "Passphrase" }).click();
  const status = page.locator(".gen-status").first();
  const before = await status.boundingBox();
  await resetLayoutShifts(page);
  const generate = page.getByRole("button", { name: de ? "Passwort erzeugen" : "Generate password" });
  if (touch) await generate.tap();
  else await generate.click();
  await expect(page.getByRole("alert")).toHaveText(
    de ? "Die Wortliste konnte nicht geladen werden. Versuchen Sie es noch einmal, oder wählen Sie „Zeichen“." : WORDLIST_ERROR,
    { timeout: 10_000 },
  );
  await page.waitForTimeout(400);
  expect(await status.boundingBox(), `${locale} ${viewport.width} px: the status line keeps its box`).toEqual(before);
  const { total, entries } = await layoutShifts(page);
  console.log(`[cls] ${test.info().project.name} generator word list failed ${locale}: ${total.toFixed(4)}`);
  expect(total, `${locale}: layout shifts:\n${JSON.stringify(entries, null, 1)}`).toBeLessThan(CLS_BUDGET);
  // Not only this width: at every width the error fits the box reserved for it (it is bolder
  // than a hint, so a reservation at the wrong weight wraps later and the error grows a line).
  const taller = await page.evaluate(() => {
    const line = document.querySelector<HTMLElement>(".gen-status")!;
    const gen = line.closest<HTMLElement>(".gen")!;
    const shown = line.querySelector<HTMLElement>(":scope > :not(.is-off)")!;
    const out: number[] = [];
    for (let w = 160; w <= 480; w++) {
      gen.style.width = `${w}px`; // CSSOM, which the CSP allows
      const withError = line.getBoundingClientRect().height;
      shown.style.display = "none";
      const reserved = line.getBoundingClientRect().height;
      shown.style.display = "";
      if (withError > reserved + 0.5) out.push(w);
    }
    gen.style.width = "";
    return out;
  });
  expect(taller, `${locale}: widths (px) at which the error is taller than its reservation`).toEqual([]);
  await ctx.close();
}
