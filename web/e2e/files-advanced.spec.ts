/**
 * File transfer edge cases: progress UI, interrupted and tampered downloads, pending uploads,
 * header-only download tokens and server-side size enforcement.
 */
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import type { Browser } from "@playwright/test";
import { OPEN, SMALL, createSecret, expect, openFresh, test, testBytes } from "./fixtures";

const sha = (b: Buffer) => createHash("sha256").update(b).digest("hex");

async function recipient(browser: Browser) {
  return (await browser.newContext()).newPage();
}

test.describe("file transfers", () => {
  test("large files show encryption and upload progress, then download progress", async ({ page, browser }) => {
    test.setTimeout(90_000);
    const data = testBytes(12 * 1024 * 1024 + 5, 11);
    await page.goto(OPEN + "/");
    await page.getByRole("tab", { name: "File" }).click();
    await page.locator('input[type="file"]').setInputFiles({ name: "big.bin", mimeType: "application/octet-stream", buffer: data });
    await expect(page.getByText("12.0 MB")).toBeVisible();
    // Hold the upload so the progress UI is observable.
    let release!: () => void;
    const held = new Promise<void>((r) => (release = r));
    await page.route("**/api/secrets/*/file", async (route) => {
      await held;
      await route.continue();
    });
    await page.getByRole("button", { name: "Encrypt and create link" }).click();
    const bar = page.getByRole("progressbar", { name: "Uploading encrypted file" });
    await expect(bar).toBeVisible({ timeout: 30_000 });
    await expect(page.getByRole("button", { name: "Uploading…" })).toBeDisabled();
    // Inputs are locked while busy.
    await expect(page.getByRole("switch", { name: /Delete after the first view/ })).toBeDisabled();
    release();
    await expect(page.getByRole("heading", { name: "Your link is ready" })).toBeVisible({ timeout: 60_000 });
    const link = await page.getByLabel("Secret link").inputValue();

    const r = await recipient(browser);
    await r.goto(link);
    await expect(r.getByText(/12\.0 MB/)).toBeVisible();
    let releaseDl!: () => void;
    const heldDl = new Promise<void>((res) => (releaseDl = res));
    await r.route("**/api/secrets/*/file", async (route) => {
      await heldDl;
      await route.continue();
    });
    const dl = r.waitForEvent("download");
    await r.getByRole("button", { name: "Reveal and download" }).click();
    await expect(r.getByRole("progressbar", { name: "Downloading and decrypting" })).toBeVisible();
    await expect(r.getByRole("heading", { name: "Decrypting your file" })).toBeVisible();
    releaseDl();
    const got = readFileSync((await (await dl).path())!);
    expect(sha(got)).toBe(sha(data));
    await expect(r.getByRole("heading", { name: "Your file is ready" })).toBeVisible();
    await expect(r.getByRole("progressbar")).toHaveCount(0);
    // "Save file again" re-saves the decrypted copy without another download.
    const again = r.waitForEvent("download");
    let refetched = false;
    r.on("request", (q) => {
      if (q.url().includes("/file")) refetched = true;
    });
    await r.getByRole("button", { name: "Save file again" }).click();
    expect(sha(readFileSync((await (await again).path())!))).toBe(sha(data));
    expect(refetched).toBe(false);
    await r.context().close();
  });

  test("an interrupted one-time download can be retried in the same tab, and the file is gone afterwards", async ({ page, browser }) => {
    const data = testBytes(50_000);
    const s = await createSecret(page, OPEN, { file: { name: "once.bin", mimeType: "application/octet-stream", buffer: data } });
    const r = await recipient(browser);
    await r.route("**/api/secrets/*/file", (route) => route.abort("connectionreset"));
    await r.goto(s.link);
    await r.getByRole("button", { name: "Reveal and download" }).click();
    const notice = r.locator(".notice", { hasText: "The file couldn't be downloaded" });
    await expect(notice).toBeVisible();
    await expect(notice).toContainText(/interrupted/);
    await expect(notice).toContainText(/Nothing was lost/);
    // No bytes arrived, so the one-time download token is still good: retry without reopening.
    await r.unroute("**/api/secrets/*/file");
    const dl = r.waitForEvent("download");
    await r.getByRole("button", { name: "Retry download" }).click();
    expect(sha(readFileSync((await (await dl).path())!))).toBe(sha(data));
    await expect(r.getByRole("heading", { name: "Your file is ready" })).toBeVisible();
    // One-time files are claimed when opened, so the link can't be used again.
    await openFresh(r, s.link);
    await expect(r.getByRole("heading", { name: "This secret isn't available" })).toBeVisible();
    await r.context().close();
  });

  test("a truncated or modified download fails integrity checks and nothing is saved", async ({ page, browser }) => {
    const data = testBytes(2_300_000, 5);
    const s = await createSecret(page, OPEN, { file: { name: "t.bin", mimeType: "application/octet-stream", buffer: data }, multiView: true });
    for (const [what, mangle] of [
      ["truncated at a chunk boundary", (b: Buffer) => b.subarray(0, 2 * (1024 * 1024 + 16))],
      ["truncated mid-chunk", (b: Buffer) => b.subarray(0, b.length - 100)],
      ["bit-flipped", (b: Buffer) => {
        const c = Buffer.from(b);
        c[c.length >> 1]! ^= 1;
        return c;
      }],
      ["with appended bytes", (b: Buffer) => Buffer.concat([b, Buffer.alloc(16)])],
    ] as const) {
      const r = await recipient(browser);
      await r.route("**/api/secrets/*/file", async (route) => {
        const res = await route.fetch();
        await route.fulfill({ response: res, body: mangle(await res.body()) });
      });
      let saved = false;
      r.on("download", () => (saved = true));
      await r.goto(s.link);
      await r.getByRole("button", { name: "Reveal and download" }).click();
      const notice = r.locator(".notice", { hasText: "The file couldn't be downloaded" });
      await expect(notice, what).toContainText(/The download was incomplete or was modified on the way\. Nothing was lost/);
      await expect(notice, what).not.toContainText("key doesn't match");
      expect(saved, what).toBe(false);
      await r.context().close();
    }
    // The genuine file is still intact (multi-view).
    const r = await recipient(browser);
    await r.goto(s.link);
    const dl = r.waitForEvent("download");
    await r.getByRole("button", { name: "Reveal and download" }).click();
    expect(sha(readFileSync((await (await dl).path())!))).toBe(sha(data));
    await r.context().close();
  });

  test("the download token travels in a header, never in a URL", async ({ page, browser }) => {
    const s = await createSecret(page, OPEN, { file: { name: "hdr.bin", mimeType: "application/octet-stream", buffer: testBytes(1000) } });
    const r = await recipient(browser);
    const urls: string[] = [];
    r.on("request", (q) => urls.push(q.url()));
    await r.goto(s.link);
    // Awaited explicitly: an async "response" listener could still be reading the body when
    // the download finishes.
    const opened = r.waitForResponse((res) => res.url().endsWith("/open"));
    const fileRequest = r.waitForRequest((q) => q.url().endsWith("/file") && q.method() === "GET");
    const dl = r.waitForEvent("download");
    await r.getByRole("button", { name: "Reveal and download" }).click();
    await dl;
    const openToken: string | undefined = (await (await opened).json()).downloadToken;
    const tokenHeader = (await fileRequest).headers()["x-download-token"];
    expect(openToken).toMatch(/^[A-Za-z0-9_-]{20,}$/);
    expect(tokenHeader).toBe(openToken);
    expect(urls.join("\n")).not.toContain(openToken!);
    expect(urls.some((u) => u.includes("?"))).toBe(false);
    await r.context().close();
  });

  test("a recipient who opens the link before the upload finishes is told to wait", async ({ page, browser }) => {
    await page.goto(OPEN + "/");
    await page.getByRole("tab", { name: "File" }).click();
    await page.locator('input[type="file"]').setInputFiles({ name: "slow.bin", mimeType: "application/octet-stream", buffer: testBytes(200_000) });
    let release!: () => void;
    const held = new Promise<void>((r) => (release = r));
    await page.route("**/api/secrets/*/file", async (route) => {
      await held;
      await route.continue();
    });
    const created = page.waitForResponse((res) => res.url().endsWith("/api/secrets") && res.request().method() === "POST");
    await page.getByRole("button", { name: "Encrypt and create link" }).click();
    const { id } = await (await created).json();

    const r = await recipient(browser);
    await r.goto(`${OPEN}/s/${id}`);
    await expect(r.getByRole("heading", { name: "The file is still uploading" })).toBeVisible();
    // The API refuses to open it too.
    const open = await r.request.post(`${OPEN}/api/secrets/${id}/open`, { headers: { "X-Hush-Client": "1" } });
    expect(open.status()).toBe(409);
    expect((await open.json()).code).toBe("not_ready");

    release();
    await expect(page.getByRole("heading", { name: "Your link is ready" })).toBeVisible();
    await r.getByRole("button", { name: "Check again" }).click();
    // Ready now. No key in this URL, so the recipient is asked for it before revealing.
    await expect(r.getByRole("button", { name: "Reveal and download" })).toBeDisabled();
    await expect(r.getByLabel("Decryption key")).toBeVisible();
    await r.context().close();
  });

  test("multi-view file downloads are counted on the tracking page", async ({ page, browser }) => {
    const s = await createSecret(page, OPEN, { file: { name: "count.bin", mimeType: "application/octet-stream", buffer: testBytes(4000) }, multiView: true });
    const r = await recipient(browser);
    for (let i = 0; i < 3; i++) {
      await openFresh(r, s.link);
      const dl = r.waitForEvent("download");
      await r.getByRole("button", { name: "Reveal and download" }).click();
      await dl;
    }
    await r.context().close();
    const token = new URL(s.trackingLink!).hash.slice(1);
    const receipt = await (await page.request.get(`${OPEN}/api/receipts`, { headers: { "X-Receipt-Token": token } })).json();
    expect(receipt).toMatchObject({ views: 3, status: "viewed", hasFile: true });
    // The bare download URL without a token gives nothing away.
    expect((await page.request.get(`${OPEN}/api/secrets/${s.id}/file`)).status()).toBe(404);
  });

  test("the server enforces the file size limit even if the browser check is bypassed", async ({ request }) => {
    const create = (fileSize: number) =>
      request.post(`${SMALL}/api/secrets`, {
        headers: { "X-Hush-Client": "1" },
        data: { ciphertext: "AQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", expiresIn: 3600, oneTime: true, passwordProtected: false, hasFile: true, fileSize },
      });
    expect((await create(1024 * 1024 + 1)).status()).toBe(413);
    const ok = await create(32);
    expect(ok.status()).toBe(201);
    const { id, uploadToken } = await ok.json();
    // Upload more bytes than declared: refused, and the secret stays unopenable.
    const put = await request.put(`${SMALL}/api/secrets/${id}/file`, {
      headers: { "X-Hush-Client": "1", "X-Upload-Token": uploadToken, "Content-Type": "application/octet-stream" },
      data: Buffer.alloc(64),
    });
    expect(put.status()).toBeGreaterThanOrEqual(400);
    const wrongToken = await request.put(`${SMALL}/api/secrets/${id}/file`, {
      headers: { "X-Hush-Client": "1", "X-Upload-Token": "nope", "Content-Type": "application/octet-stream" },
      data: Buffer.alloc(32),
    });
    expect([403, 404]).toContain(wrongToken.status());
  });
});
