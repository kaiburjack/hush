/**
 * A new UI build on the server while a tab is open (src/lib/buildWatch.ts): X-Hush-Build is
 * rewritten on every API response. After three sightings over a minute the UI offers a reload
 * (overlay: no layout shift, 44 px, polite, focus untouched), loads the next ID-free page in full,
 * and never reloads while a revealed secret is on screen. Runs on desktop and the phone/tablet
 * projects; the separately hosted UI has its own test in split-ui.spec.ts.
 */
import { OPEN, createSecret, expect, test } from "./fixtures";
import { NEW_BUILD, distBuild, expectNotice, markDocument, reloadedFor, requestAndWait, sameDocument, serveNewBuild } from "./build-skew";
import { recordLayoutShifts } from "./layout-shift";
import { plainShell } from "./route-helpers";

const EN = {
  label: "What do you need?",
  create: "Create request link",
  ready: "Your request is ready",
  title: "Update available.",
  announce: "An update is available. Reload the page to use the new version.",
  reload: "Reload",
  dismiss: "Dismiss",
  nav: "Main",
  help: "Help",
};
const DE = {
  label: "Was benötigen Sie?",
  create: "Anfrage-Link erstellen",
  ready: "Ihre Anfrage ist bereit",
  title: "Aktualisierung verfügbar.",
  announce: "Eine Aktualisierung ist verfügbar. Laden Sie die Seite neu, um die neue Version zu verwenden.",
  reload: "Neu laden",
  dismiss: "Schließen",
  nav: "Hauptmenü",
  help: "Hilfe",
};

test.beforeEach(async ({ page }) => {
  await page.clock.install();
  await recordLayoutShifts(page);
});

test("the embedded page, its API and the Vite build name the same build", async ({ page }) => {
  const id = distBuild();
  const res = await page.request.get(OPEN + "/api/config");
  expect(res.headers()["x-hush-build"]).toBe(id);
  expect(((await res.json()) as { build: string }).build).toBe(id);
  const html = await (await page.request.get(OPEN + "/")).text();
  expect(html.match(/<meta name="hush-build"[^>]*>/g)).toEqual([`<meta name="hush-build" content="${id}">`]);
});

for (const [lang, s] of [["en", EN], ["de", DE]] as const) {
  test.describe(`${lang}`, () => {
    test.use({ locale: lang === "de" ? "de-DE" : "en-US" });

    test("offers the update without moving anything, then loads the next ID-free page in full", async ({ page }) => {
      await serveNewBuild(page, OPEN);
      await requestAndWait(page, OPEN, OPEN, s);
      await expectNotice(page, s, `${lang}: update notice`);
      expect(await reloadedFor(page)).toBeNull();

      await markDocument(page);
      await page.getByRole("navigation", { name: s.nav }).getByRole("link", { name: s.help }).click();
      await expect(page).toHaveURL(OPEN + "/help");
      await expect(page.getByRole("heading", { level: 1 })).toBeVisible();
      expect(await sameDocument(page), "a full page load").toBe(false);
      expect(await reloadedFor(page)).toBe(NEW_BUILD);
    });
  });
}

test("Reload reloads once per build; the reloaded page only offers it, and Dismiss hides it", async ({ page }) => {
  // The plain shell loads /api/config: one more sighting, so the reloaded page knows of the
  // update a minute later (with the config in the page, after two).
  await plainShell(page);
  await serveNewBuild(page, OPEN);
  await requestAndWait(page, OPEN, OPEN, EN);
  const notice = page.getByRole("region", { name: EN.title });
  const loaded = page.waitForEvent("load");
  // The reloaded page's first look at the stored request (its 60 s re-check starts then).
  const checked = page.waitForResponse((r) => r.url().endsWith("/response"));
  await notice.getByRole("button", { name: EN.reload }).click();
  await loaded;
  await checked;
  await expect(page.getByRole("heading", { name: "Request a secret" })).toBeVisible();
  expect(await reloadedFor(page)).toBe(NEW_BUILD);
  // The reloaded page still runs the old bundle (a stale shell): a minute later it only offers
  // the reload again, and the next ID-free link routes in place (no reload loop).
  const polled = page.waitForResponse((r) => r.url().endsWith("/response"));
  await page.clock.fastForward(61_000);
  await polled;
  await expect(notice).toBeVisible();
  await markDocument(page);
  await page.getByRole("navigation", { name: EN.nav }).getByRole("link", { name: EN.help }).click();
  await expect(page).toHaveURL(OPEN + "/help");
  expect(await sameDocument(page), "routed in place").toBe(true);
  await notice.getByRole("button", { name: EN.dismiss }).click();
  await expect(notice).toHaveCount(0);
  await expect(page.getByRole("status").filter({ hasText: EN.announce })).toHaveCount(0);
});

test("no reload while a revealed secret is on screen", async ({ page }) => {
  const { link } = await createSecret(page, OPEN, { text: "never reloaded away" });
  // Opening a secret takes two API calls (status, open); the plain shell's config load is the
  // third sighting that makes the update known while the secret is on screen.
  await plainShell(page);
  await serveNewBuild(page, OPEN);
  await page.goto(link);
  const reveal = page.getByRole("button", { name: "Reveal secret" });
  await expect(reveal).toBeVisible();
  await page.clock.fastForward(61_000);
  const opened = page.waitForResponse((r) => r.url().endsWith("/open"));
  await reveal.click();
  await opened; // the third sighting, more than a minute after the first: an update is known now
  await expect(page.getByLabel("Secret content")).toHaveText("never reloaded away");
  await markDocument(page);
  await page.clock.fastForward(61_000);
  // Held: no notice next to the secret, and the next link routes in place instead of reloading.
  await expect(page.getByRole("region", { name: EN.title })).toHaveCount(0);
  await expect(page.getByRole("status").filter({ hasText: EN.announce })).toHaveCount(0);
  await page.getByRole("navigation", { name: EN.nav }).getByRole("link", { name: "Share" }).click();
  await expect(page).toHaveURL(OPEN + "/");
  expect(await sameDocument(page), "routed in place").toBe(true);
  expect(await reloadedFor(page)).toBeNull();
  // The secret is gone from the screen: now the update is offered.
  await expect(page.getByRole("region", { name: EN.title })).toBeVisible();
});
