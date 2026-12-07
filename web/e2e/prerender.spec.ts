/**
 * Prerendered first views (src/prerender/render.tsx, internal/server/prerender.go): the server's
 * HTML shows each page's top bar and heading before the bundle has loaded, in the visitor's
 * language and theme, and the app's first render draws exactly that view over it: the same
 * elements, attributes and text, in the same place, with no layout shift.
 *
 * Each test holds the bundle back, records the prerendered view, then lets the app load and
 * compares.
 */
import type { BrowserContext, Page } from "@playwright/test";
import { BRANDED, OPEN, SSO, STRICT, expect, login, test } from "./fixtures";
import { layoutShifts, recordLayoutShifts } from "./layout-shift";

interface View {
  outline: string;
  boxes: Record<string, number[]>;
}

/** The top bar and the heading as an outline (elements, the attributes that matter, text), and where they are. */
function firstView(page: Page): Promise<View> {
  return page.evaluate(() => {
    const ATTRS = ["id", "class", "href", "src", "alt", "title", "aria-label", "aria-current", "aria-hidden", "tabindex", "type"];
    const walk = (el: Element, depth: number): string => {
      const attrs = ATTRS.filter((a) => el.hasAttribute(a)).map((a) => ` ${a}="${el.getAttribute(a)}"`);
      let s = `${"  ".repeat(depth)}<${el.localName}${attrs.join("")}>\n`;
      for (const n of el.childNodes) {
        if (n instanceof Element) s += walk(n, depth + 1);
        else if (n.nodeType === Node.TEXT_NODE && n.textContent!.trim()) s += `${"  ".repeat(depth + 1)}${JSON.stringify(n.textContent)}\n`;
      }
      return s;
    };
    const top = document.querySelector("#root header.topbar");
    const heading = document.querySelector("#root main .page-header");
    const box = (sel: string) => {
      const r = document.querySelector(sel)?.getBoundingClientRect();
      return r ? [r.x, r.y, r.width, r.height].map((v) => Math.round(v * 10) / 10) : [];
    };
    return {
      outline: (top ? walk(top, 0) : "(no top bar)\n") + (heading ? walk(heading, 0) : "(no heading)\n"),
      boxes: { brand: box("#root .topbar .brand"), nav: box("#root .topbar nav"), account: box("#root .topbar .account"), h1: box("#root main h1"), lede: box("#root main .lede") },
    };
  });
}

/**
 * Opens `url` with the bundle held back: returns the prerendered view and the page's document
 * language and theme, then lets the app load and returns its view once it has rendered.
 */
async function prerenderedThenApp(page: Page, url: string) {
  await recordLayoutShifts(page);
  let release!: () => void;
  const held = new Promise<void>((r) => (release = r));
  await page.route(/\/assets\/index-[\w-]+\.js$/, async (route) => {
    await held;
    await route.continue();
  });
  await page.goto(url, { waitUntil: "commit" });
  await page.locator("#root header.topbar").waitFor();
  const before = await firstView(page);
  const doc = await page.evaluate(() => ({
    lang: document.documentElement.lang,
    theme: document.documentElement.dataset.theme ?? null,
    primary: document.documentElement.style.getPropertyValue("--primary"),
  }));
  release();
  // The footer is the app's: it isn't prerendered.
  await expect(page.locator("#root footer.footer")).toBeVisible();
  const after = await firstView(page);
  const shifts = await layoutShifts(page);
  return { before, after, doc, shifts };
}

async function expectSameView(page: Page, url: string) {
  const r = await prerenderedThenApp(page, url);
  expect(r.after.outline, "the app drew the prerendered view").toBe(r.before.outline);
  expect(r.after.boxes, "in the same place").toEqual(r.before.boxes);
  expect(r.shifts.entries, "no layout shift").toEqual([]);
  return r;
}

test.describe("prerendered first views", () => {
  for (const path of ["/", "/request", "/receipts", "/help", "/s/prerender-test-id", "/no-such-page", "/Request/"]) {
    test(`the app draws the prerendered view of ${path}`, async ({ page }) => {
      const r = await expectSameView(page, OPEN + path);
      expect(r.before.outline).toContain("<h1>");
      expect(r.doc.lang).toBe("en");
    });
  }

  test("pages that depend on the browser's state prerender only the top bar", async ({ page }) => {
    const r = await prerenderedThenApp(page, OPEN + "/receipt");
    expect(r.before.outline).toContain("(no heading)");
    expect(r.before.boxes.brand).toEqual(r.after.boxes.brand);
    expect(r.shifts.entries).toEqual([]);
  });

  test("German, from the browser's languages, before the bundle loads", async ({ browser }) => {
    const ctx = await browser.newContext({ locale: "de-DE" });
    const page = await ctx.newPage();
    const r = await expectSameView(page, OPEN + "/");
    expect(r.doc.lang).toBe("de");
    expect(r.before.outline).toContain('"Geheimnisse sicher teilen"');
    await ctx.close();
  });

  test("the visitor's saved language and theme apply before the bundle loads", async ({ context, page }) => {
    await saveChoices(context, { "hush:lang": "de", "hush:theme": "dark" });
    const r = await expectSameView(page, OPEN + "/help");
    expect(r.doc).toMatchObject({ lang: "de", theme: "dark" });
    await expect(page.locator("html")).toHaveAttribute("data-theme", "dark");
  });

  test("branded and read-only: logo, name, colors and the operator's dark mode", async ({ page }) => {
    const r = await expectSameView(page, BRANDED + "/");
    expect(r.doc.theme).toBe("dark");
    expect(r.doc.primary).toBe("#c2410c");
    expect(r.before.outline).toContain('"Acme Vault"');
    expect(r.before.outline).toContain("brand-logo");
    expect(r.before.outline).not.toContain('href="/request"');
    expect(r.before.outline).toContain('"Open a shared secret"');
  });

  test("hidden app name, no help page, no theme switcher: the saved theme doesn't apply", async ({ context, page }) => {
    await saveChoices(context, { "hush:theme": "dark" });
    const r = await expectSameView(page, STRICT + "/help");
    expect(r.before.outline).toContain('aria-label="Strict Hush"');
    expect(r.before.outline).not.toContain("brand-name");
    expect(r.before.outline).not.toContain('href="/help"');
    expect(r.doc.theme).toBeNull();
  });

  test("signed out on an instance with accounts: the sign-in link returns to the page", async ({ page }) => {
    const r = await expectSameView(page, SSO + "/s/prerender-test-id");
    expect(r.before.outline).toContain('href="/auth/login?next=%2Fs%2Fprerender-test-id"');
    expect(r.before.outline).not.toContain('href="/dashboard"');
  });

  test("signed in: the visitor's own top bar and dashboard, never in a shared cache", async ({ page }) => {
    await login(page, "prerender@example.com", "/");
    const r = await expectSameView(page, SSO + "/dashboard");
    expect(r.before.outline).toContain('title="prerender@example.com"');
    expect(r.before.outline).toContain('href="/dashboard"');
    expect(r.before.outline).toContain("prerender@example.com");
    const res = await page.request.get(SSO + "/dashboard", { headers: { "Sec-Fetch-Mode": "navigate", "Sec-Fetch-Dest": "document", "Sec-Fetch-Site": "cross-site" } });
    expect(res.headers()["cache-control"]).toBe("private, no-cache");
    expect(res.headers()["cdn-cache-control"]).toBe("no-store");
    expect(await res.text(), "a link followed from another site (webmail) still gets the signed-in view").toContain("prerender@example.com");
  });

  test("the boot script and stylesheet are allowed by their hashes; the config is in the page", async ({ request }) => {
    const home = await request.get(OPEN + "/");
    const csp = home.headers()["content-security-policy"]!;
    expect(csp).toMatch(/script-src 'self' 'sha256-[\w+/=]+'/);
    expect(csp).toMatch(/style-src 'self' 'sha256-[\w+/=]+'/);
    const html = await home.text();
    expect(html, "the bundle's stylesheet is inline").not.toMatch(/<link[^>]+rel="stylesheet"/);
    expect(html).toContain('<script type="application/json" id="hush-config">{');
  });

  test("caching: a page that depends on the session is never shared-cacheable", async ({ request }) => {
    // Without accounts a page depends on nothing in the request but the path (and Accept-Encoding).
    const open = await request.get(OPEN + "/");
    expect(open.headers()["cache-control"]).toBe("no-cache");
    expect(open.headers()["vary"]).toBe("Accept-Encoding");
    // With accounts it depends on the session cookie: private, and explicitly not for edges
    // (many CDNs ignore Vary), signed out or in, with or without an ID in the path.
    for (const path of ["/", "/s/prerender-test-id"]) {
      const res = await request.get(SSO + path);
      expect(res.headers()["cache-control"], path).toBe("private, no-cache");
      expect(res.headers()["cdn-cache-control"], path).toBe("no-store");
      expect(res.headers()["surrogate-control"], path).toBe("no-store");
      expect(res.headers()["vary"], path).toMatch(/\bCookie\b/);
    }
    expect(await (await request.get(SSO + "/s/prerender-test-id")).text()).toContain("next=%2Fs%2Fprerender-test-id");
  });
});

/** Saved switcher choices, as the app stores them, before any page script runs. */
async function saveChoices(context: BrowserContext, items: Record<string, string>) {
  await context.addInitScript((kv) => {
    for (const [k, v] of Object.entries(kv)) localStorage.setItem(k, v);
  }, items);
}
