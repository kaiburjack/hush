/**
 * Security properties checked across whole user sessions rather than single requests.
 */
import { createHash } from "node:crypto";
import type { Page, Request } from "@playwright/test";
import { OPEN, SSO, createSecret, expect, login, openFresh, test, testBytes, uniqueEmail } from "./fixtures";

const ID = "AAAAAAAAAAAAAAAAAAAAAA";
const STATE_CHANGING: [string, string][] = [
  ["POST", "/api/secrets"],
  ["POST", `/api/secrets/${ID}/open`],
  ["PUT", `/api/secrets/${ID}/file`],
  ["DELETE", "/api/receipts"],
  ["POST", "/api/requests"],
  ["POST", `/api/requests/${ID}/response`],
  ["DELETE", `/api/requests/${ID}`],
  ["DELETE", `/api/me/secrets/${ID}`],
  ["DELETE", `/api/me/requests/${ID}`],
  ["PATCH", "/api/secrets"],
];

test.describe("CSRF", () => {
  for (const [method, path] of STATE_CHANGING) {
    test(`${method} ${path} needs the X-Hush-Client header`, async ({ request }) => {
      const without = await request.fetch(OPEN + path, { method, data: method === "PUT" ? Buffer.alloc(1) : {} });
      expect(without.status(), "without header").toBe(403);
      expect((await without.json()).code).toBe("forbidden");
      const withHeader = await request.fetch(OPEN + path, { method, headers: { "X-Hush-Client": "1" }, data: method === "PUT" ? Buffer.alloc(1) : {} });
      expect(withHeader.status(), "with header").not.toBe(403);
    });
  }

  test("a page on another origin can neither send the header nor read responses", async ({ browser }) => {
    // A foreign origin without our CSP (the webhook receiver). A separate context, because the
    // browser rightly logs CORS errors that the console guard on `page` would flag.
    const page = await (await browser.newContext()).newPage();
    await page.goto("http://127.0.0.1:18409/health");
    const result = await page.evaluate(async (target) => {
      const out: Record<string, string> = {};
      try {
        const r = await fetch(target + "/api/secrets", {
          method: "POST",
          credentials: "include",
          headers: { "X-Hush-Client": "1", "Content-Type": "application/json" },
          body: "{}",
        });
        out.withHeader = String(r.status);
      } catch (e) {
        out.withHeader = "blocked";
      }
      try {
        const r = await fetch(target + "/api/config", { credentials: "include" });
        out.read = String(r.status);
      } catch {
        out.read = "blocked";
      }
      return out;
    }, OPEN);
    // No CORS: the preflight for the custom header fails and cross-origin reads are opaque errors.
    expect(result).toEqual({ withHeader: "blocked", read: "blocked" });
    await page.context().close();
  });
});

/** Collects everything the browser sends: URLs, headers and bodies. */
function recordTraffic(page: Page) {
  const sent: string[] = [];
  const urls: string[] = [];
  const onRequest = (r: Request) => {
    urls.push(r.url());
    sent.push(r.url(), JSON.stringify(r.headers()));
    const body = r.postDataBuffer();
    if (body) sent.push(body.toString("latin1"));
  };
  page.on("request", onRequest);
  return { all: () => sent.join("\n"), urls: () => urls.join("\n") };
}

test.describe("nothing secret ever leaves the browser", () => {
  test("a full create / open / request session sends no plaintext, keys or passwords", async ({ page, browser }) => {
    const markers = {
      text: "PLAINTEXT-MARKER-7f3a",
      password: "PASSWORD-MARKER-91c2",
      note: "NOTE-MARKER-c0de",
      fileName: "FILENAME-MARKER-55.txt",
      label: "LABEL-MARKER-ab12",
      reply: "REPLY-MARKER-ee77",
    };
    const fileContent = Buffer.concat([Buffer.from("FILE-CONTENT-MARKER-1234 "), testBytes(5000)]);
    const creator = recordTraffic(page);

    const t = await createSecret(page, OPEN, { text: markers.text, password: markers.password, separateKey: true });
    const f = await createSecret(page, OPEN, { file: { name: markers.fileName, mimeType: "text/plain", buffer: fileContent }, note: markers.note });
    await page.goto(OPEN + "/request");
    await page.getByLabel("What do you need?").fill(markers.label);
    await page.getByRole("button", { name: "Create request link" }).click();
    const respondLink = await page.getByLabel("Link to send").inputValue();
    const reqId = new URL(respondLink).pathname.split("/").pop()!;
    const stored = JSON.parse((await page.evaluate((id) => localStorage.getItem("hush:req:" + id), reqId))!);

    const recipientPage = await (await browser.newContext()).newPage();
    const recipient = recordTraffic(recipientPage);
    await recipientPage.goto(t.link);
    await recipientPage.getByLabel("Decryption key").fill(t.key!);
    await recipientPage.getByLabel("Password", { exact: true }).fill(markers.password);
    await recipientPage.getByRole("button", { name: "Reveal secret" }).click();
    await expect(recipientPage.getByLabel("Secret content")).toHaveText(markers.text);
    await openFresh(recipientPage, f.link);
    const dl = recipientPage.waitForEvent("download");
    await recipientPage.getByRole("button", { name: "Reveal and download" }).click();
    await dl;
    await openFresh(recipientPage, respondLink);
    await recipientPage.getByLabel("Secret", { exact: true }).fill(markers.reply);
    await recipientPage.getByRole("button", { name: "Encrypt and send" }).click();
    await expect(recipientPage.getByRole("heading", { name: "Sent" })).toBeVisible();
    await recipientPage.context().close();

    await page.goto(`${OPEN}/inbox/${reqId}`);
    await page.getByRole("button", { name: "Reveal reply" }).click();
    await expect(page.getByLabel("Secret content")).toHaveText(markers.reply);

    const everything = creator.all() + "\n" + recipient.all();
    for (const [name, value] of Object.entries(markers)) expect(everything, name).not.toContain(value);
    expect(everything).not.toContain("FILE-CONTENT-MARKER");
    expect(everything, "separate key").not.toContain(t.key!);
    expect(everything, "file link key").not.toContain(new URL(f.link).hash.slice(1));
    expect(everything, "request private key").not.toContain(stored.privateKey);
    expect(everything, "label key").not.toContain(stored.labelKey);
    // Bearer tokens may travel in headers, never in URLs.
    const urls = creator.urls() + "\n" + recipient.urls();
    expect(urls).not.toContain(stored.manageToken);
    expect(urls).not.toContain(new URL(t.trackingLink!).hash.slice(1));
    expect(urls).not.toMatch(/[?&](token|key)=/);
  });

  test("outbound navigation sends no Referer", async ({ page }) => {
    const s = await createSecret(page, OPEN, { text: "referrer" });
    await openFresh(page, s.link);
    await expect(page.getByRole("button", { name: "Reveal secret" })).toBeVisible();
    const target = "http://127.0.0.1:18409/health";
    const req = page.waitForRequest(target);
    // Simulate a link the recipient might follow from the page (e.g. in custom footer text).
    await page.evaluate((href) => {
      const a = document.createElement("a");
      a.href = href;
      a.textContent = "outbound";
      document.body.append(a);
      a.click();
    }, target);
    expect((await req).headers()["referer"]).toBeUndefined();
  });
});

test.describe("response headers", () => {
  test("every kind of response carries the security headers", async ({ request }) => {
    const index = await (await request.get(OPEN + "/")).text();
    const asset = index.match(/\/assets\/[^"]+\.js/)![0];
    for (const path of ["/", "/s/x", "/receipt", "/request", "/r/x", "/inbox/x", "/dashboard", "/nope", "/api/config", "/api/secrets/x", asset, "/healthz"]) {
      const r = await request.get(OPEN + path);
      const h = r.headers();
      expect(h["x-content-type-options"], path).toBe("nosniff");
      expect(h["referrer-policy"], path).toBe("no-referrer");
      expect(h["x-frame-options"], path).toBe("DENY");
      const csp = h["content-security-policy"] ?? "";
      expect(csp, path).toContain("default-src");
      expect(csp, path).toContain("frame-ancestors 'none'");
      expect(csp, path).not.toContain("unsafe-eval");
      expect(csp, path).not.toMatch(/script-src[^;]*unsafe-inline/);
      if (path.startsWith("/api/")) expect(h["cache-control"], path).toBe("no-store, no-transform");
    }
  });

  test("the SPA shell's one inline script is the boot script, allowed by its hash", async ({ request }) => {
    const res = await request.get(OPEN + "/");
    const html = await res.text();
    // The embedded config is a data block (type="application/json"): never run.
    const inline = [...html.matchAll(/<script(?![^>]*\bsrc=)([^>]*)>([\s\S]*?)<\/script>/g)].filter(
      ([, attrs]) => !/\btype="application\/json"/.test(attrs!),
    );
    expect(inline).toHaveLength(1);
    const hash = createHash("sha256").update(inline[0]![2]!).digest("base64");
    expect(res.headers()["content-security-policy"]).toContain(`script-src 'self' 'sha256-${hash}';`);
  });

  test("unknown API routes are JSON 404s, not the SPA", async ({ request }) => {
    const r = await request.get(OPEN + "/api/does-not-exist");
    expect(r.status()).toBe(404);
    expect(r.headers()["content-type"]).toContain("application/json");
  });
});

test.describe("session cookie", () => {
  test("is HttpOnly, SameSite=Lax, host-only and invisible to scripts", async ({ page }) => {
    await login(page, uniqueEmail("cookie"));
    await expect(page.getByText(/Signed in as/)).toBeVisible();
    const cookies = await page.context().cookies(SSO);
    const session = cookies.find((c) => c.name.endsWith("hush_session"))!;
    expect(session).toBeTruthy();
    expect(session.httpOnly).toBe(true);
    expect(session.sameSite).toBe("Lax");
    expect(session.path).toBe("/");
    expect(session.domain).toBe("localhost"); // host-only
    expect(session.expires).toBeGreaterThan(Date.now() / 1000);
    // The login-state cookie is cleared after sign-in.
    expect(cookies.find((c) => c.name.endsWith("hush_login"))).toBeUndefined();
    expect(await page.evaluate(() => document.cookie)).not.toContain("hush_session");
  });

  test("a tampered session cookie is ignored", async ({ page, context }) => {
    await login(page, uniqueEmail("tamper"));
    await expect(page.getByText(/Signed in as/)).toBeVisible();
    const session = (await context.cookies(SSO)).find((c) => c.name.endsWith("hush_session"))!;
    const v = session.value;
    const flipped = v.slice(0, 10) + (v[10] === "A" ? "B" : "A") + v.slice(11);
    await context.addCookies([{ ...session, value: flipped }]);
    const me = await page.evaluate(() => fetch("/api/me").then((r) => r.json()));
    expect(me.user).toBeNull();
  });
});
