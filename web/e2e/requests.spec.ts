import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import type { Browser, Page } from "@playwright/test";
import { b64uDecode, b64uEncode, concatBytes } from "../src/crypto/encoding";
import { generateRequestKeyPair } from "../src/crypto/request";
import { OPEN, SSO, expect, login, openFresh, replyAuth, test, testBytes, uniqueEmail } from "./fixtures";

async function createRequest(page: Page, origin: string, label: string) {
  await page.goto(origin + "/request");
  await page.getByLabel("What do you need?").fill(label);
  await page.getByRole("button", { name: "Create request link" }).click();
  const respondLink = await page.getByLabel("Link to send").inputValue();
  // Full 256-bit fingerprint of the requester's hybrid public key + the label key; never a private key.
  expect(respondLink).toMatch(/\/r\/[A-Za-z0-9_-]{22}#[A-Za-z0-9_-]{43}\.[A-Za-z0-9_-]{43}$/);
  const id = new URL(respondLink).pathname.split("/").pop()!;
  const inboxLink = `${origin}/inbox/${id}`;
  await expect(page.getByRole("link", { name: "Open inbox" })).toHaveAttribute("href", `/inbox/${id}`);
  return { id, respondLink, inboxLink };
}

/** The responder is a different person: separate cookies and storage. */
async function responderPage(browser: Browser) {
  const ctx = await browser.newContext();
  return ctx.newPage();
}

async function reply(browser: Browser, respondLink: string, text: string) {
  const responder = await responderPage(browser);
  await responder.goto(respondLink);
  await responder.getByLabel("Secret", { exact: true }).fill(text);
  await responder.getByRole("button", { name: "Encrypt and send" }).click();
  await expect(responder.getByRole("heading", { name: "Sent" })).toBeVisible();
  await responder.context().close();
}

async function exportData(page: Page) {
  await page.getByRole("button", { name: "Export key" }).click();
  return page.getByLabel("Export data").inputValue();
}

test.describe("secret requests", () => {
  test("text reply is decrypted only in the requester's inbox", async ({ page, browser }) => {
    const { respondLink, inboxLink } = await createRequest(page, OPEN, "Please send the staging DB password");

    // Inbox before a reply.
    await page.getByRole("link", { name: "Open inbox" }).click();
    await expect(page.getByRole("heading", { name: "No reply yet" })).toBeVisible();
    expect(page.url()).toBe(inboxLink);

    const responder = await responderPage(browser);
    await responder.goto(respondLink);
    await expect(responder.getByRole("heading", { name: "You've been asked for a secret" })).toBeVisible();
    await expect(responder.getByText("Please send the staging DB password")).toBeVisible();
    // The fingerprint and label key are stripped from the address bar.
    expect(new URL(responder.url()).hash).toBe("");
    await responder.getByLabel("Secret", { exact: true }).fill("pg://staging:hunter2@db");
    await responder.getByRole("button", { name: "Encrypt and send" }).click();
    await expect(responder.getByRole("heading", { name: "Sent" })).toBeVisible();

    // A second reply is refused.
    await openFresh(responder, respondLink);
    await expect(responder.getByText("This request is closed")).toBeVisible();
    await expect(responder.getByText(/Someone already replied/)).toBeVisible();

    // The responder's browser has no private key, so the inbox can't be used there.
    await openFresh(responder, inboxLink);
    await expect(responder.getByRole("heading", { name: "Inbox key missing" })).toBeVisible();
    await expect(responder.getByLabel("Paste export data")).toBeVisible();
    await responder.context().close();

    // The inbox page polls; "Check now" makes it immediate.
    await page.getByRole("button", { name: "Check now" }).click();
    await page.getByRole("button", { name: "Reveal reply" }).click();
    await expect(page.getByLabel("Secret content")).toHaveText("pg://staging:hunter2@db");

    // The reply is one-time.
    await openFresh(page, inboxLink);
    await expect(page.getByRole("heading", { name: "This reply isn't available" })).toBeVisible();
  });

  test("ML-KEM runs as plain JS: no .wasm request, no CSP relaxation, no CSP violation", async ({ page, browser }) => {
    const watch = (p: Page) => {
      const wasm: string[] = [];
      const violations: string[] = [];
      p.on("request", (r) => /\.wasm($|\?)/i.test(r.url()) && wasm.push(r.url()));
      p.on("response", (r) => /application\/wasm/i.test(r.headers()["content-type"] ?? "") && wasm.push(r.url()));
      p.on("console", (m) => /Content Security Policy|wasm-unsafe-eval|WebAssembly/i.test(m.text()) && violations.push(m.text()));
      p.on("pageerror", (e) => violations.push(String(e)));
      return { wasm, violations };
    };
    const requester = watch(page);
    const nav = page.waitForResponse((r) => r.url() === OPEN + "/request" && r.request().resourceType() === "document");
    const { respondLink } = await createRequest(page, OPEN, "csp check");
    const csp = (await nav).headers()["content-security-policy"] ?? "";
    expect(csp).toMatch(/script-src 'self' 'sha256-[\w+/]+=*';/); // and the boot script's hash only
    expect(csp).not.toContain("wasm-unsafe-eval");
    expect(csp).not.toContain("unsafe-eval");

    // The responder encapsulates and the requester decapsulates, both in the browser.
    const responder = await responderPage(browser);
    const other = watch(responder);
    const respNav = responder.waitForResponse((r) => r.request().resourceType() === "document");
    await responder.goto(respondLink);
    expect((await respNav).headers()["content-security-policy"]).toBe(csp);
    await responder.getByLabel("Secret", { exact: true }).fill("pq reply");
    await responder.getByRole("button", { name: "Encrypt and send" }).click();
    await expect(responder.getByRole("heading", { name: "Sent" })).toBeVisible();
    await page.getByRole("link", { name: "Open inbox" }).click();
    await page.getByRole("button", { name: "Reveal reply" }).click();
    await expect(page.getByLabel("Secret content")).toHaveText("pq reply");

    for (const w of [requester, other]) {
      expect(w.wasm).toEqual([]);
      expect(w.violations).toEqual([]);
    }
    await responder.context().close();
  });

  test("the server only ever sees the encrypted label and public key", async ({ page, request }) => {
    const sent: string[] = [];
    page.on("request", (r) => sent.push(r.url() + "\n" + (r.postData() ?? "")));
    const { id } = await createRequest(page, OPEN, "label-marker-7731");
    const stored = await page.evaluate((k) => localStorage.getItem(k), `hush:req:${id}`);
    const rec = JSON.parse(stored!);
    expect(rec).toMatchObject({ v: 2, id, label: "label-marker-7731" });
    expect(b64uDecode(rec.pqSeed).length).toBe(64);
    expect(b64uDecode(rec.publicKey).length).toBe(1250);

    const all = sent.join("\n");
    expect(all).not.toContain("label-marker-7731");
    expect(all).not.toContain(rec.privateKey);
    expect(all).not.toContain(rec.pqSeed);
    expect(all).not.toContain(rec.labelKey);
    // Only the verifier goes to the server: the reply token itself never does (§1.4).
    const auth = await replyAuth(rec.labelKey);
    expect(all).not.toContain(auth["X-Reply-Token"]);

    expect((await request.get(`${OPEN}/api/requests/${id}`)).status()).toBe(404);
    const pub = await (await request.get(`${OPEN}/api/requests/${id}`, { headers: auth })).json();
    expect(pub.label).not.toBe("");
    expect(pub.label).not.toContain("label-marker");
    expect(pub.publicKey).toBe(rec.publicKey);
  });

  test("file reply", async ({ page, browser }) => {
    const data = testBytes(1_500_000, 11);
    const { respondLink, inboxLink } = await createRequest(page, OPEN, "Upload the signed contract");
    const responder = await responderPage(browser);
    await responder.goto(respondLink);
    await responder.getByRole("tab", { name: "File" }).click();
    await responder.locator('input[type="file"]').setInputFiles({ name: "contract.pdf", mimeType: "application/pdf", buffer: data });
    await responder.getByRole("button", { name: "Encrypt and send" }).click();
    await expect(responder.getByRole("heading", { name: "Sent" })).toBeVisible({ timeout: 30_000 });
    await responder.context().close();

    await openFresh(page, inboxLink);
    const dl = page.waitForEvent("download");
    await page.getByRole("button", { name: "Reveal and download" }).click();
    const download = await dl;
    expect(download.suggestedFilename()).toBe("contract.pdf");
    const got = readFileSync((await download.path())!);
    expect(createHash("sha256").update(got).digest("hex")).toBe(createHash("sha256").update(data).digest("hex"));
  });

  const swaps: [string, (real: Uint8Array, evil: Uint8Array) => Uint8Array][] = [
    ["the whole key", (_real, evil) => evil],
    ["only the ML-KEM half (P-256 kept)", (real, evil) => concatBytes(real.subarray(0, 66), evil.subarray(66))],
    ["only the P-256 half (ML-KEM kept)", (real, evil) => concatBytes(real.subarray(0, 1), evil.subarray(1, 66), real.subarray(66))],
    ["an old 65-byte P-256 key", (_real, evil) => evil.slice(1, 66)],
  ];
  for (const [what, swap] of swaps) {
    test(`a swapped public key (${what}) is detected and nothing is encrypted`, async ({ page, browser }) => {
      const { id, respondLink } = await createRequest(page, OPEN, "swap me");
      const evil = (await generateRequestKeyPair()).publicKey;

      const responder = await responderPage(browser);
      const posts: string[] = [];
      responder.on("request", (r) => r.method() === "POST" && posts.push(r.url()));
      await responder.route(`**/api/requests/${id}`, async (route) => {
        const res = await route.fetch();
        const json = await res.json();
        json.publicKey = b64uEncode(swap(b64uDecode(json.publicKey), evil));
        await route.fulfill({ response: res, json });
      });
      await responder.goto(respondLink);
      await expect(responder.getByText("This request may have been tampered with")).toBeVisible();
      await expect(responder.getByRole("button", { name: "Encrypt and send" })).toHaveCount(0);
      await expect(responder.getByText("swap me")).toHaveCount(0);
      expect(posts).toEqual([]);
      await responder.context().close();
    });
  }

  test("an old (v1) responder link is explained, not used", async ({ page, browser }) => {
    const { respondLink } = await createRequest(page, OPEN, "old link");
    const responder = await responderPage(browser);
    const posts: string[] = [];
    responder.on("request", (r) => r.method() === "POST" && posts.push(r.url()));
    await responder.goto(respondLink.replace(/#.*/, "#0123456789abcdef0123456789abcdef"));
    await expect(responder.getByText("This request link is outdated")).toBeVisible();
    await expect(responder.getByRole("button", { name: "Encrypt and send" })).toHaveCount(0);
    expect(posts).toEqual([]);
    await responder.context().close();
  });

  test("a responder link without its fingerprint is refused", async ({ page, browser }) => {
    const { respondLink } = await createRequest(page, OPEN, "incomplete link");
    const responder = await responderPage(browser);
    await responder.goto(respondLink.replace(/#.*/, ""));
    await expect(responder.getByText("Can't verify this request link")).toBeVisible();
    await expect(responder.getByRole("button", { name: "Encrypt and send" })).toHaveCount(0);
    // A truncated fragment is refused the same way.
    await openFresh(responder, respondLink.replace(/#.*/, "#abc123"));
    await expect(responder.getByText("Can't verify this request link")).toBeVisible();
    await responder.context().close();
  });

  test("an anonymous requester is flagged as unverified", async ({ page, browser }) => {
    const { respondLink } = await createRequest(page, OPEN, "who am I");
    const responder = await responderPage(browser);
    await responder.goto(respondLink);
    await expect(responder.getByText("The requester isn't signed in")).toBeVisible();
    await expect(responder.getByRole("button", { name: "Encrypt and send" })).toBeVisible();
    await responder.context().close();
  });

  test("the key can be exported and the reply collected in another browser", async ({ page, browser }) => {
    const { id, respondLink, inboxLink } = await createRequest(page, OPEN, "move me");
    const exported = await exportData(page);
    expect(JSON.parse(exported)).toMatchObject({ v: 2, id });
    await reply(browser, respondLink, "collected elsewhere");

    const other = await responderPage(browser);
    await other.goto(inboxLink);
    await expect(other.getByRole("heading", { name: "Inbox key missing" })).toBeVisible();

    // Garbage and an export for a different request are refused.
    await other.getByLabel("Paste export data").fill("{nope");
    await other.getByRole("button", { name: "Import" }).click();
    await expect(other.getByText(/isn't valid export data/)).toBeVisible();
    // Keys that don't belong together: a foreign public key, or only one foreign private part.
    const stranger = await generateRequestKeyPair();
    for (const patch of [
      { publicKey: b64uEncode(stranger.publicKey) },
      { pqSeed: b64uEncode(stranger.pqSeed) },
      { privateKey: b64uEncode(stranger.ecPrivateKeyPkcs8) },
    ]) {
      await other.getByLabel("Paste export data").fill(JSON.stringify({ ...JSON.parse(exported), ...patch }));
      await other.getByRole("button", { name: "Import" }).click();
      await expect(other.getByText("The keys in that export don't belong together.")).toBeVisible();
      await other.getByLabel("Paste export data").fill("");
    }
    // An old v1 (P-256-only) export is refused.
    const { pqSeed: _seed, ...v1 } = JSON.parse(exported);
    await other.getByLabel("Paste export data").fill(JSON.stringify({ ...v1, v: 1, publicKey: b64uEncode(b64uDecode(v1.publicKey).subarray(1, 66)) }));
    await other.getByRole("button", { name: "Import" }).click();
    await expect(other.getByText(/older version without post-quantum protection/)).toBeVisible();

    await other.getByLabel("Paste export data").fill(exported);
    await other.getByRole("button", { name: "Import" }).click();
    await other.getByRole("button", { name: "Reveal reply" }).click();
    await expect(other.getByLabel("Secret content")).toHaveText("collected elsewhere");
    expect(await other.evaluate((k) => JSON.parse(localStorage.getItem(k)!).collected, `hush:req:${id}`)).toBe(true);
    await other.context().close();
  });

  test("import refuses to replace a stored key for the same request", async ({ page }) => {
    const a = await createRequest(page, OPEN, "first");
    const exportedA = JSON.parse(await exportData(page));
    await page.getByRole("button", { name: "Make another request" }).click();
    const b = await createRequest(page, OPEN, "second");
    const exportedB = JSON.parse(await exportData(page));

    // B's keys under A's id: A is already stored here with a different private key.
    await page.goto(OPEN + "/request");
    await page.getByText("Import a request from another browser").click();
    await page.getByLabel("Paste export data").fill(JSON.stringify({ ...exportedB, id: a.id }));
    await page.getByRole("button", { name: "Import" }).click();
    await expect(page.getByText(/already has a different key/)).toBeVisible();
    const still = await page.evaluate((k) => JSON.parse(localStorage.getItem(k)!), `hush:req:${a.id}`);
    expect(still.privateKey).toBe(exportedA.privateKey);
    expect(b.id).not.toBe(a.id);
  });

  test("requests stored in this browser are listed with live status", async ({ page, browser }) => {
    const { respondLink } = await createRequest(page, OPEN, "listed request");
    await page.goto(OPEN + "/request");
    const section = page.getByRole("region", { name: "Requests in this browser" });
    const row = section.getByRole("listitem", { name: "listed request" });
    await expect(row.getByText("Awaiting secret")).toBeVisible();

    await reply(browser, respondLink, "listed reply");
    await page.reload();
    await expect(row.getByText("Secret provided")).toBeVisible();
    await expect(row.getByText("A reply is waiting")).toBeVisible();
    // The nav badge counts replies waiting to be collected.
    await expect(page.getByRole("link", { name: /^Requests\s*, 1 reply waiting$/ })).toBeVisible();

    await row.getByRole("button", { name: "Export" }).click();
    await expect(row.getByLabel("Export data")).toHaveValue(/"privateKey"/);

    // An active request is revoked on the server first; then its key can be forgotten.
    await row.getByRole("button", { name: "Revoke" }).click();
    await expect(row.getByRole("button", { name: "Revoke request" })).toBeFocused();
    await row.getByRole("button", { name: "Revoke request" }).click();
    await expect(row.getByText("Revoked")).toBeVisible();
    await row.getByRole("button", { name: "Forget" }).click();
    await row.getByRole("button", { name: "Forget key" }).click();
    await expect(section.getByRole("listitem", { name: "listed request" })).toHaveCount(0);

    // Another browser has none of them.
    const other = await responderPage(browser);
    await other.goto(OPEN + "/request");
    await expect(other.getByRole("region", { name: "Requests in this browser" }).getByRole("listitem")).toHaveCount(0);
    await other.context().close();
  });

  test("cancelling a request closes it for the responder", async ({ page, browser }) => {
    const { id, respondLink, inboxLink } = await createRequest(page, OPEN, "never mind");
    await openFresh(page, inboxLink);
    await page.getByRole("button", { name: "Cancel request" }).click();
    await page.getByRole("group", { name: "Confirm cancellation" }).getByRole("button", { name: "Cancel request" }).click();
    await expect(page.getByText("Request cancelled")).toBeVisible();
    expect(await page.evaluate((k) => JSON.parse(localStorage.getItem(k)!).cancelled, `hush:req:${id}`)).toBe(true);

    const responder = await responderPage(browser);
    await responder.goto(respondLink);
    await expect(responder.getByText(/cancelled it/)).toBeVisible();
    await responder.context().close();
  });

  test("on an SSO instance the responder sees who is asking, without signing in", async ({ page, browser }) => {
    const email = uniqueEmail("asker");
    await login(page, email, "/request");
    const { respondLink } = await createRequest(page, SSO, "API key for the billing service");
    const responder = await responderPage(browser);
    await responder.goto(respondLink);
    await expect(responder.getByRole("heading", { name: `${email} is asking for a secret` })).toBeVisible();
    await expect(responder.getByText("API key for the billing service")).toBeVisible();
    await expect(responder.getByText("The requester isn't signed in")).toHaveCount(0);
    await expect(responder.getByRole("button", { name: "Encrypt and send" })).toBeVisible();
    await responder.context().close();
  });

  test("unknown request link", async ({ page }) => {
    // A well-formed link (fingerprint and label key), so the reply token is sent and the server
    // answers not_found; a link without the label key is refused before anything is fetched.
    await page.goto(`${OPEN}/r/AAAAAAAAAAAAAAAAAAAAAA#${"A".repeat(43)}.${"B".repeat(42)}A`);
    await expect(page.getByText("This request doesn't exist")).toBeVisible();
  });
});
