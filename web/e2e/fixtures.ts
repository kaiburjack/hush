import { test as base, expect, type Browser, type BrowserContext, type Page } from "@playwright/test";
import { existsSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { b64uDecode } from "../src/crypto/encoding";
import { deriveReplyToken } from "../src/crypto/request";

/** Origins of the server instances started by playwright.config.ts. */
export const SSO = "http://localhost:18401"; // mock OIDC, audit, webhooks, metrics
export const OPEN = "http://localhost:18402"; // anonymous creation
export const BRANDED = "http://localhost:18403"; // read-only reader with custom theme (shares OPEN's DB)
export const LIMITED = "http://localhost:18404"; // tight rate limit (shared bucket: only for rate-limit tests), 1 MiB files
export const SMALL = "http://localhost:18405"; // small size/expiry limits, no rate limit
export const PARITY = "http://localhost:18406"; // restricted recipients, email codes, SMTP sink, API token, logout redirect
export const PARITY_LINKS = "http://127.0.0.1:18406"; // PARITY's links_url (a different origin)
export const STRICT = "http://localhost:18407"; // require_for_all + every policy flag forced
/** A separately hosted UI (e2e/static-ui.mjs serving dist/) and its APIs (README "Hosting the UI separately"). */
export const SPLIT_API = "http://localhost:18411"; // "split": frontend_url = SPLIT_UI, same site (SameSite=Lax)
export const SPLIT_UI = "http://localhost:18412"; // config.json → SPLIT_API
export const SPLIT_UNLISTED = "http://localhost:18413"; // config.json → SPLIT_API, but not a listed origin
export const XSITE_API = "https://localhost:18414"; // "split-xsite": https, frontend_url = XSITE_UI (SameSite=None)
export const XSITE_UI = "http://127.0.0.1:18415"; // config.json → XSITE_API; another site than localhost
export const BAD_CONFIG_UI = "http://localhost:18416"; // config.json names a plain-http remote API
export const NO_CONFIG_UI = "http://localhost:18417"; // no config.json: same-origin mode on a static host
export const ASSETS = "http://localhost:18418"; // "assets": http.assets_url = ASSET_ORIGIN + "/hush"
export const ASSET_ORIGIN = "http://127.0.0.1:18419"; // e2e/static-ui.mjs as an asset origin (CORS for ASSETS)

// Expected noise: the browser logs every 4xx response the UI handles deliberately.
const IGNORED = [
  /Failed to load resource: the server responded with a status of (401|403|404|408|409|412|413|429|502|503|504|507)/,
  // Network failures that tests inject on purpose (route.abort); the UI's handling is asserted there.
  /Failed to load resource: net::ERR_(CONNECTION_RESET|FAILED|ABORTED|TIMED_OUT|EMPTY_RESPONSE)/,
];
/**
 * Permissions-Policy features that Chrome recognises only on some platforms: Linux desktop Chrome
 * has neither Web Bluetooth nor Web Share, so it warns "Unrecognized feature" for the header's
 * `bluetooth=()` and `web-share=()` (CI runs on Linux). The header keeps them to deny the APIs
 * where they exist. Tolerated on Linux only, so a misspelt feature still fails everywhere else.
 */
const PLATFORM_FEATURES = process.platform === "linux" ? ["bluetooth", "web-share"] : [];
const platformFeatureWarning = (text: string) => {
  const m = /^Error with Permissions-Policy header: Unrecognized feature: '([a-z-]+)'\.$/.exec(text);
  return m !== null && PLATFORM_FEATURES.includes(m[1]!);
};
/** Policy problems are failures even when Chrome only logs them as warnings. */
const POLICY_MESSAGE = /content security policy|trusted.?type|permissions[- ]policy|feature policy|cross-origin-(embedder|resource|opener)-policy/i;
/** Prefix of the console line the init script writes for every `securitypolicyviolation` event. */
export const VIOLATION_PREFIX = "[hush-e2e] securitypolicyviolation";

/** Runs in every document before page scripts: turns CSP / Trusted Types violations into console errors. */
function reportViolations(prefix: string) {
  document.addEventListener(
    "securitypolicyviolation",
    (e) => {
      console.error(
        `${prefix}: ${e.effectiveDirective || e.violatedDirective} blocked=${e.blockedURI || "inline"} ` +
          `at ${e.sourceFile || "?"}:${e.lineNumber}:${e.columnNumber} sample=${JSON.stringify(e.sample)} ` +
          `disposition=${e.disposition}`,
      );
    },
    true,
  );
}

/** Watches one browser context: every page in it reports errors, CSP/TT violations and policy warnings. */
async function instrument(context: BrowserContext, errors: string[]) {
  await context.addInitScript(reportViolations, VIOLATION_PREFIX);
  context.on("weberror", (e) => errors.push(`pageerror: ${e.error().message}`));
  context.on("console", (m) => {
    const text = m.text();
    if (IGNORED.some((re) => re.test(text))) return;
    // Server-rendered sign-in error pages (/auth/*) answer 4xx and run under a sandboxing CSP with
    // no scripts: their load error and the "frame is sandboxed" notice are expected there.
    if (/\/(auth|mock-oidc)\//.test(m.location()?.url ?? "") && /Failed to load resource|frame is sandboxed/.test(text)) return;
    if (/^Blocked script execution in '[^']*\/(auth|mock-oidc)\/[^']*' because the document's frame is sandboxed/.test(text)) return;
    // security-extra's cross-origin attacker page (port 18409) is meant to be blocked by CORS.
    if (/from origin 'http:\/\/127\.0\.0\.1:18409' has been blocked by CORS policy/.test(text)) return;
    // split-ui's unlisted UI origin is meant to be refused by the API's CORS policy.
    if (/from origin 'http:\/\/localhost:18413' has been blocked by CORS policy/.test(text)) return;
    // Firefox words both "Cross-Origin Request Blocked: …" and names only the API's URL: matched
    // by the refused page's origin instead.
    if (/Cross-Origin Request Blocked:/.test(text) && /^(http:\/\/127\.0\.0\.1:18409|http:\/\/localhost:18413)\//.test(m.page()?.url() ?? "")) return;
    if (m.type() === "error") errors.push(`console: ${text}`);
    else if (m.type() === "warning" && POLICY_MESSAGE.test(text) && !platformFeatureWarning(text)) errors.push(`console warning: ${text}`);
  });
}

/**
 * Every test fails on any uncaught exception, console.error, CSP or Trusted Types violation, or a
 * console warning about CSP / Trusted Types / Permissions-Policy, so every flow doubles as a
 * policy and runtime-error check. This covers the default `page` and every context a test opens
 * with `browser.newContext()` (patched for the duration of the test).
 */
export const test = base.extend<{ consoleErrors: string[] }>({
  consoleErrors: [
    async ({ context, browser }, use) => {
      const errors: string[] = [];
      await instrument(context, errors);
      const original = browser.newContext.bind(browser);
      browser.newContext = async (...args: Parameters<Browser["newContext"]>) => {
        const ctx = await original(...args);
        await instrument(ctx, errors);
        return ctx;
      };
      try {
        await use(errors);
      } finally {
        browser.newContext = original;
      }
      expect(errors, "unexpected browser errors or policy violations").toEqual([]);
    },
    { auto: true },
  ],
});
export { expect };

/**
 * Lets pages in `context` read and write the clipboard. Chrome needs the permissions; Playwright
 * can't grant them in Firefox, where the "firefox" project's testing preferences allow it instead.
 */
export async function allowClipboard(context: BrowserContext, origin?: string) {
  if (context.browser()?.browserType().name() !== "chromium") return;
  await context.grantPermissions(["clipboard-read", "clipboard-write"], origin ? { origin } : undefined);
}

let counter = 0;
/** A unique email per call so parallel tests never share a dashboard. */
/**
 * The responder's X-Reply-Token header for a request whose label key (b64u, from the link or the
 * stored record) is given: without it the server treats the request as unknown (DESIGN §1.4).
 */
export async function replyAuth(labelKey: string): Promise<Record<string, string>> {
  return { "X-Reply-Token": await deriveReplyToken(b64uDecode(labelKey)) };
}

export const uniqueEmail = (prefix: string, domain = "example.com") =>
  `${prefix}-${process.pid}-${Date.now().toString(36)}-${counter++}@${domain}`;

/** Signs in through the mock OIDC provider on the SSO instance. */
/**
 * Signs in on the "sso" instance, then opens `next`. The sign-in runs as HTTP requests that share
 * the page's cookies, and the page starts with a plain navigation: after the form's
 * POST → 302 → 303 chain in the page, Chrome on the slow Linux CI runners sometimes left Playwright
 * without the page's network events, so page.route() mocks never applied (a mocked 401 reached
 * the real server and created the secret). Tests of the sign-in flow itself (rejections, the
 * denied page, next= handling) use signInInPage.
 */
export async function login(page: Page, email: string, next = "/") {
  const form = await page.request.get(`${SSO}/auth/login?next=${encodeURIComponent(next)}`);
  expect(form.ok(), "mock sign-in page").toBe(true);
  const unescape = (v: string) => v.replace(/&#34;/g, '"').replace(/&#39;/g, "'").replace(/&lt;/g, "<").replace(/&gt;/g, ">").replace(/&amp;/g, "&");
  const hidden = Object.fromEntries(
    [...(await form.text()).matchAll(/<input type="hidden" name="([^"]+)" value="([^"]*)">/g)].map((m) => [m[1]!, unescape(m[2]!)]),
  );
  expect(Object.keys(hidden), "the mock sign-in form's hidden fields").toContain("state");
  const done = await page.request.post(form.url(), { form: { ...hidden, email, name: "Dev User", verified: "1" } });
  expect(done.ok(), `signed in and redirected to ${next}`).toBe(true);
  await page.goto(`${SSO}${next}`);
}

/**
 * Submits the mock provider's sign-in form and waits until the page the flow ends on has loaded.
 * A test that navigated on before that would cancel that page's scripts mid-download, which
 * Firefox reports as an integrity failure (of the empty body).
 */
export async function submitMockSignIn(page: Page) {
  await Promise.all([page.waitForEvent("load"), page.getByRole("button", { name: "Sign in" }).click()]);
}

/** Signs in through the mock provider's page in the browser, ending (loaded) wherever the flow ends. */
export async function signInInPage(page: Page, email: string, next = "/") {
  await page.goto(`${SSO}/auth/login?next=${encodeURIComponent(next)}`);
  await expect(page.getByRole("heading", { name: "Mock sign-in" })).toBeVisible();
  await page.locator("#email").fill(email);
  await submitMockSignIn(page);
}

export interface CreateOptions {
  text?: string;
  file?: { name: string; mimeType: string; buffer: Buffer };
  note?: string;
  password?: string;
  multiView?: boolean;
  separateKey?: boolean;
}

export interface Created {
  link: string;
  key: string | null;
  trackingLink: string | null;
  id: string;
}

/** Fills the create form on the current origin and returns the generated links. */
export async function createSecret(page: Page, origin: string, o: CreateOptions): Promise<Created> {
  await page.goto(origin + "/");
  if (o.file) {
    await page.getByRole("tab", { name: "File" }).click();
    await page.locator('input[type="file"]').setInputFiles(o.file);
    if (o.note) await page.getByLabel(/^Note/).fill(o.note);
  } else {
    await page.getByLabel("Secret", { exact: true }).fill(o.text ?? "");
  }
  if (o.multiView) await page.getByRole("switch", { name: /Delete after the first view/ }).uncheck();
  if (o.password) {
    await page.getByRole("switch", { name: /Require a password/ }).check();
    await page.getByLabel("Password", { exact: true }).fill(o.password);
  }
  if (o.separateKey) await page.getByRole("switch", { name: /Send the key separately/ }).check();
  await page.getByRole("button", { name: "Encrypt and create link" }).click();
  await expect(page.getByRole("heading", { name: "Your link is ready" })).toBeVisible({ timeout: 30_000 });

  const link = await page.getByLabel(o.separateKey ? "Link" : "Secret link", { exact: true }).inputValue();
  const key = o.separateKey ? await page.getByLabel("Decryption key").inputValue() : null;
  const tracking = page.getByLabel("Tracking link");
  const trackingLink = (await tracking.count()) ? await tracking.inputValue() : null;
  const id = new URL(link).pathname.split("/").pop()!;
  return { link, key, trackingLink, id };
}

/** Opens a link in a fresh document (fragment-only navigations don't reload). */
export async function openFresh(page: Page, url: string) {
  await page.goto("about:blank");
  await page.goto(url);
}

/** Reads an NDJSON file written by a server or the webhook receiver. */
export function readNdjson<T = Record<string, unknown>>(file: string): T[] {
  const path = join(process.env.E2E_RUN_DIR!, file);
  if (!existsSync(path)) return [];
  return readFileSync(path, "utf8")
    .split("\n")
    .filter(Boolean)
    .map((l) => JSON.parse(l) as T);
}

/** Deterministic pseudo-random bytes (crypto.getRandomValues caps at 64 KiB). */
export function testBytes(n: number, seed = 1): Buffer {
  const b = Buffer.alloc(n);
  let x = seed >>> 0 || 1;
  for (let i = 0; i < n; i++) {
    x ^= x << 13;
    x ^= x >>> 17;
    x ^= x << 5;
    b[i] = x & 0xff;
  }
  return b;
}
