import { defineConfig, devices } from "@playwright/test";
import { execFileSync } from "node:child_process";
import { existsSync, mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";

/**
 * End-to-end suite: drives the real UI in Google Chrome (and Firefox) against real `hush`
 * server processes (one per configuration under e2e/configs/).
 *
 *   npm run test:e2e        # builds frontend + server, then runs everything
 *   npx playwright test     # reuse an existing ../bin/hush build
 *   npm run test:perf       # Core Web Vitals + Lighthouse only
 */

const bin = resolve(import.meta.dirname, "../bin/hush");
const sink = resolve(import.meta.dirname, "../bin/hush-smtp-sink");
for (const b of [bin, sink]) {
  if (!existsSync(b)) {
    throw new Error(`Binary not found at ${b}. Run \`npm run test:e2e\` (or \`make build\`) first.`);
  }
}

// One scratch directory per run, shared with the servers and test workers via env.
process.env.E2E_RUN_DIR ??= mkdtempSync(join(tmpdir(), "hush-e2e-"));
process.env.E2E_WEBHOOK_SECRET ??= "e2e-webhook-secret-0123456789";
process.env.E2E_BRANDING_DIR ??= resolve(import.meta.dirname, "e2e/branding");

// A self-signed certificate for the "split-xsite" instance: a UI on another site needs
// SameSite=None; Secure cookies, so its API must be https (README "Hosting the UI separately").
const tlsKey = join(process.env.E2E_RUN_DIR!, "tls-key.pem");
const tlsCert = join(process.env.E2E_RUN_DIR!, "tls-cert.pem");
if (!existsSync(tlsCert)) {
  execFileSync("openssl", ["req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes", "-days", "2",
    "-subj", "/CN=localhost", "-addext", "subjectAltName=DNS:localhost,IP:127.0.0.1", "-keyout", tlsKey, "-out", tlsCert], { stdio: "ignore" });
}

const server = (name: string, port: number, scheme = "http") => ({
  command: `"${bin}" -config e2e/configs/${name}.yaml`,
  url: `${scheme}://127.0.0.1:${port}/healthz`,
  ignoreHTTPSErrors: scheme === "https",
  reuseExistingServer: false,
  stdout: "ignore" as const,
  stderr: "pipe" as const,
  timeout: 20_000,
});

/** Main flows that also run on phones and tablets (DESIGN: mobile is a core path). */
const MOBILE_SPECS = /(mobile|layout-shift|layout-shift-slow|network|prefetch|i18n|recovery|split-ui-mobile|reveal-hide|version-skew|generator|nav|pwa)\.spec\.ts$/;
const FUNCTIONAL_IGNORE = [/perf\.spec\.ts$/, /(^|[/-])mobile\.spec\.ts$/];
const touch = { isMobile: true, hasTouch: true, deviceScaleFactor: 2, userAgent: devices["Pixel 7"].userAgent };

export default defineConfig({
  testDir: "e2e",
  fullyParallel: true,
  // One worker per core: the tests mostly wait on browsers and servers, so this beats the
  // default (half the cores) — locally 8 → 16 workers took the suite from ~153s to ~116s,
  // flake-free over repeated runs. CI too: with the default, a 2-vCPU runner (private
  // repositories) ran all tests in one worker, about half an hour.
  workers: "100%",
  forbidOnly: !!process.env.CI,
  retries: process.env.CI ? 1 : 0,
  reporter: process.env.CI ? "github" : "list",
  timeout: 45_000,
  expect: { timeout: 10_000 },
  use: {
    // English UI regardless of the machine's locale; German flows set locale "de-DE" themselves.
    locale: "en-US",
    headless: true,
    acceptDownloads: true,
    trace: "retain-on-failure",
    screenshot: "only-on-failure",
    // Page routes don't see requests a service worker answers: the worker runs in pwa.spec.ts
    // only (which allows it), so that every other spec's routes keep applying.
    serviceWorkers: "block",
  },
  projects: [
    // "teardown" (not "dependencies") so that --repeat-each still repeats the functional suite.
    // Chrome: the locally installed Google Chrome (channel "chrome"); no browser download needed.
    { name: "functional", testIgnore: FUNCTIONAL_IGNORE, use: { channel: "chrome" }, teardown: "perf" },
    // The same suite in Firefox (Playwright's build: `npx playwright install firefox`). Desktop
    // only: Playwright has no mobile emulation for Firefox.
    {
      name: "firefox",
      testIgnore: FUNCTIONAL_IGNORE,
      use: {
        browserName: "firefox",
        // Clipboard reads in tests (fixtures.ts allowClipboard): Firefox's testing preferences, as
        // Playwright can't grant clipboard permissions there.
        launchOptions: { firefoxUserPrefs: { "dom.events.asyncClipboard.readText": true, "dom.events.testing.asyncClipboard": true } },
      },
    },
    {
      name: "phone-320",
      testMatch: MOBILE_SPECS,
      use: { channel: "chrome", viewport: { width: 320, height: 640 }, ...touch },
    },
    {
      name: "phone-390",
      testMatch: MOBILE_SPECS,
      use: { channel: "chrome", viewport: { width: 390, height: 844 }, ...touch },
    },
    {
      name: "tablet-768",
      testMatch: MOBILE_SPECS,
      use: { channel: "chrome", viewport: { width: 768, height: 1024 }, ...touch },
    },
    // Timing-sensitive: runs after the functional suite, one test at a time, so other tests
    // don't compete for CPU. `npm run test:perf` runs it on its own.
    { name: "perf", testMatch: /perf\.spec\.ts$/, use: { channel: "chrome" }, fullyParallel: false, timeout: 180_000 },
  ],
  webServer: [
    {
      command: "node e2e/webhook-receiver.mjs",
      url: "http://127.0.0.1:18409/health",
      reuseExistingServer: false,
    },
    server("sso", 18401),
    server("open", 18402),
    server("branded", 18403),
    server("limited", 18404),
    server("small", 18405),
    {
      // Catches every mail the "parity" instance sends (codes, notifications).
      command: `"${sink}" -addr 127.0.0.1:18425 -out "${process.env.E2E_RUN_DIR}/mails.ndjson" -tls none`,
      port: 18425,
      reuseExistingServer: false,
      timeout: 10_000,
    },
    server("parity", 18406),
    server("strict", 18407),
    // A separately hosted UI (static-ui.mjs serving dist/) and its APIs: "split" on the same
    // site (SameSite=Lax), "split-xsite" on another site over https (SameSite=None; Secure).
    server("split", 18411),
    server("split-xsite", 18414, "https"),
    // http.assets_url: "assets" loads its bundle and word list from the asset origin on 18419.
    server("assets", 18418),
    {
      command:
        "node e2e/static-ui.mjs 18419=assets:http://localhost:18418 18412=http://localhost:18411 18413=http://localhost:18411 " +
        "18415=https://localhost:18414 18416=http://api.example.com 18417=-",
      url: "http://127.0.0.1:18417/",
      reuseExistingServer: false,
      timeout: 10_000,
    },
  ],
});
