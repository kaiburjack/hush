/**
 * The header nav (Layout.tsx, styles.css "Header"), on desktop and in the phone and tablet
 * projects, signed out and signed in, in English and German: one row (below 768 px a row of its
 * own that scrolls sideways instead of wrapping, with the account action next to the brand), no
 * space held for the replies badge, which appears over the link's corner without moving anything
 * or covering text, the current page's link in view, 44 px tap targets, no overflow, no shift.
 */
import type { Page } from "@playwright/test";
import { OPEN, SSO, expect, login, test, uniqueEmail } from "./fixtures";
import { CLS_BUDGET, layoutShifts, recordLayoutShifts } from "./layout-shift";
import { checkScreen, isTouch } from "./screen-checks";

const TEXT = {
  "en-US": { nav: "Main", share: "Share", requests: /^Requests/, receipts: "Receipts", help: "Help", signOut: "Sign out" },
  "de-DE": { nav: "Hauptmenü", share: "Teilen", requests: /^Anfragen/, receipts: "Bestätigungen", help: "Hilfe", signOut: "Abmelden" },
} as const;

/** Boxes of the nav's links, and of their text (a Range over the label). */
async function linkBoxes(page: Page) {
  return page.evaluate(() =>
    [...document.querySelectorAll<HTMLElement>(".nav > a")].map((a) => {
      const r = a.getBoundingClientRect();
      const range = document.createRange();
      range.selectNodeContents(a.firstChild!);
      const tr = range.getBoundingClientRect();
      return { name: a.textContent ?? "", x: r.x, y: r.y, w: r.width, h: r.height, textLeft: tr.left, textRight: tr.right, textTop: tr.top };
    }),
  );
}

for (const locale of ["en-US", "de-DE"] as const) {
  for (const who of ["signed out", "signed in"] as const) {
    test(`header nav: ${locale}, ${who}`, async ({ browser }) => {
      const use = test.info().project.use;
      const ctx = await browser.newContext({ ...use, locale });
      const page = await ctx.newPage();
      await recordLayoutShifts(page);
      const t = TEXT[locale];
      if (who === "signed in") {
        await login(page, uniqueEmail("nav"));
        await page.waitForURL(SSO + "/");
      } else await page.goto(OPEN + "/");
      const nav = page.getByRole("navigation", { name: t.nav });
      await expect(nav.getByRole("link", { name: t.share })).toBeVisible();
      const vw = page.viewportSize()!.width;

      // One row; the links sit next to each other with no gap held for the (empty) badge.
      const boxes = await linkBoxes(page);
      expect(new Set(boxes.map((b) => Math.round(b.y))).size, JSON.stringify(boxes)).toBe(1);
      for (const b of boxes) {
        const [left, right] = [b.textLeft - b.x, b.x + b.w - b.textRight];
        expect(Math.abs(left - right), `${b.name}: ${left} px before its text, ${right} px after`).toBeLessThan(1);
      }
      const gaps = boxes.slice(1).map((b, i) => Math.round(b.x - (boxes[i]!.x + boxes[i]!.w)));
      expect(new Set(gaps).size, `gaps between links: ${gaps}`).toBe(1);
      if (who === "signed in") {
        const out = page.getByRole("button", { name: t.signOut });
        await expect(out).toBeInViewport({ ratio: 1 });
        const ob = (await out.boundingBox())!;
        // Below 768 px next to the brand, above the nav's row; otherwise after the nav, on its row.
        if (vw < 768) expect(ob.y + ob.height).toBeLessThanOrEqual(boxes[0]!.y + 1);
        else expect(Math.abs(ob.y + ob.height / 2 - (boxes[0]!.y + boxes[0]!.h / 2))).toBeLessThan(3);
      }
      await checkScreen(page, `header ${locale} ${who}`, isTouch(use));

      // A waiting reply: the badge (drawn here by hand, as the app does) moves no link and
      // covers no text, its own link's or the next one's.
      await page.evaluate(() => {
        const b = document.createElement("span");
        b.className = "nav-badge";
        b.textContent = "3";
        document.querySelector(".nav-badged")!.append(b);
      });
      expect((await linkBoxes(page)).map(({ name: _, ...box }) => box)).toEqual(boxes.map(({ name: _, ...box }) => box));
      const badge = (await page.locator(".nav-badge").boundingBox())!;
      const i = boxes.findIndex((b) => t.requests.test(b.name));
      expect(badge.x, "clear of its link's text").toBeGreaterThanOrEqual(boxes[i]!.textRight - 0.5);
      expect(badge.x + badge.width, "clear of the next link's text").toBeLessThanOrEqual(boxes[i + 1]!.textLeft + 0.5);

      // The current page's link is scrolled into the row's view (Help is the last one).
      await page.goto((who === "signed in" ? SSO : OPEN) + "/help");
      const help = nav.getByRole("link", { name: t.help });
      await expect(help).toHaveClass(/active/);
      const hb = (await help.boundingBox())!;
      expect(hb.x).toBeGreaterThanOrEqual(0);
      expect(hb.x + hb.width).toBeLessThanOrEqual(vw);

      const { total, entries } = await layoutShifts(page);
      expect(total, JSON.stringify(entries, null, 1)).toBeLessThan(CLS_BUDGET);
      await ctx.close();
    });
  }
}
