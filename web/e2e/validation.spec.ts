/**
 * W5 input validation in the browser: nothing the server or the sender's metadata says is taken on
 * trust. Server answers are tampered with through page.route.
 */
import type { Page, Route } from "@playwright/test";
import { OPEN, SSO, createSecret, expect, login, openFresh, test, testBytes, uniqueEmail } from "./fixtures";
import { plainShell } from "./route-helpers";

/** Rewrites the JSON answer of the real `open` call. */
async function tamperOpen(page: Page, change: (body: Record<string, unknown>) => Record<string, unknown>) {
  await page.route(/\/api\/secrets\/[^/]+\/open$/, async (route: Route) => {
    const res = await route.fetch();
    const body = (await res.json()) as Record<string, unknown>;
    await route.fulfill({ response: res, json: change(body) });
  });
}

/** Records every request for a file body (to prove refused downloads never start). */
function fileRequests(page: Page): string[] {
  const seen: string[] = [];
  page.on("request", (r) => {
    if (/\/file(\?|$)/.test(new URL(r.url()).pathname) || !r.url().startsWith(OPEN)) seen.push(`${r.method()} ${r.url()}`);
  });
  return seen;
}

async function fileSecret(page: Page, name = "data.bin", size = 5000) {
  return createSecret(page, OPEN, { file: { name, mimeType: "application/octet-stream", buffer: testBytes(size, 3) } });
}

test.describe("downloads are checked (W5 item 1)", () => {
  test("the file name from the metadata is sanitized before saving", async ({ page }) => {
    const s = await fileSecret(page, ".hidden‮txt.pdf");
    await openFresh(page, s.link);
    const dl = page.waitForEvent("download");
    await page.getByRole("button", { name: "Reveal and download" }).click();
    expect((await dl).suggestedFilename()).toBe("_hiddentxt.pdf");
  });

  for (const url of ["https://evil.example/api/secrets/x/file", "//evil.example/api/secrets/x/file", "/\t/evil.example/x", "/api/me/secrets"]) {
    test(`a download location ${JSON.stringify(url)} is refused without a request`, async ({ page }) => {
      const s = await fileSecret(page);
      await page.goto("about:blank");
      await tamperOpen(page, (b) => ({ ...b, downloadUrl: url }));
      const seen = fileRequests(page);
      await page.goto(s.link);
      await page.getByRole("button", { name: "Reveal and download" }).click();
      await expect(page.getByText(/download somewhere unexpected/)).toBeVisible();
      expect(seen).toEqual([]);
    });
  }

  test("a size that disagrees with the metadata is refused before downloading", async ({ page }) => {
    const s = await fileSecret(page);
    await page.goto("about:blank");
    await tamperOpen(page, (b) => ({ ...b, fileSize: (b.fileSize as number) + 16 }));
    const seen = fileRequests(page);
    await page.goto(s.link);
    await page.getByRole("button", { name: "Reveal and download" }).click();
    await expect(page.getByText(/doesn't have the size the sender's metadata says/)).toBeVisible();
    expect(seen).toEqual([]);
  });

  test("a server that sends more bytes than the file can have is cut off, and nothing is saved", async ({ page }) => {
    const s = await fileSecret(page);
    await page.goto("about:blank");
    await page.route(/\/api\/secrets\/[^/]+\/file$/, async (route) => {
      const res = await route.fetch();
      const body = Buffer.concat([await res.body(), Buffer.alloc(4096, 1)]);
      await route.fulfill({ status: 200, body, headers: { "Content-Type": "application/octet-stream" } });
    });
    let downloaded = false;
    page.on("download", () => (downloaded = true));
    await page.goto(s.link);
    await page.getByRole("button", { name: "Reveal and download" }).click();
    await expect(page.getByText(/incomplete or was modified/)).toBeVisible();
    expect(downloaded).toBe(false);
  });

  test("a truncated download is reported as incomplete, and nothing is saved", async ({ page }) => {
    const s = await fileSecret(page);
    await page.goto("about:blank");
    await page.route(/\/api\/secrets\/[^/]+\/file$/, async (route) => {
      const res = await route.fetch();
      await route.fulfill({ status: 200, body: (await res.body()).subarray(0, 3000), headers: { "Content-Type": "application/octet-stream" } });
    });
    let downloaded = false;
    page.on("download", () => (downloaded = true));
    await page.goto(s.link);
    await page.getByRole("button", { name: "Reveal and download" }).click();
    await expect(page.getByText(/incomplete or was modified/)).toBeVisible();
    expect(downloaded).toBe(false);
  });
});

test.describe("sign-out redirects (W5 item 2)", () => {
  for (const redirect of ["/\t/evil.example/", "/\\evil.example/", "javascript:alert(1)", "\n//evil.example"]) {
    test(`a redirect of ${JSON.stringify(redirect)} is not followed`, async ({ page }) => {
      await login(page, uniqueEmail("redir"));
      await page.route("**/auth/logout", (route) => route.fulfill({ status: 200, json: { redirect } }));
      const offsite: string[] = [];
      page.on("request", (r) => {
        if (!r.url().startsWith(SSO) && !r.url().startsWith("about:")) offsite.push(r.url());
      });
      await page.getByRole("button", { name: "Sign out" }).click();
      await page.waitForURL(SSO + "/");
      expect(offsite).toEqual([]);
    });
  }
});

test.describe("one strict base64url rule (W5 item 3)", () => {
  test("a padded or non-canonical key in the link is not accepted", async ({ page }) => {
    const s = await createSecret(page, OPEN, { text: "strict keys" });
    const key = s.link.split("#")[1]!;
    const last = key.at(-1)!;
    // 43 chars for 32 bytes: the last char's two spare bits must be zero.
    const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    const nonCanonical = key.slice(0, -1) + alphabet[alphabet.indexOf(last) + 1];
    for (const bad of [`${key}=`, nonCanonical]) {
      await openFresh(page, `${s.link.split("#")[0]}#${bad}`);
      await expect(page.getByLabel("Decryption key")).toBeVisible();
      await expect(page.getByRole("alert").first()).toBeVisible();
    }
    // The real key still works (and nothing was burned by the bad ones).
    await openFresh(page, s.link);
    await page.getByRole("button", { name: "Reveal secret" }).click();
    await expect(page.getByLabel("Secret content")).toHaveText("strict keys");
  });

  test("a pasted link with surrounding spaces and newlines still works", async ({ page }) => {
    const s = await createSecret(page, OPEN, { text: "pasted", separateKey: true });
    await openFresh(page, s.link);
    await page.getByLabel("Decryption key").fill(`  \n${s.link}#${s.key}\t \n`);
    await page.getByRole("button", { name: "Reveal secret" }).click();
    await expect(page.getByLabel("Secret content")).toHaveText("pasted");
  });
});

test.describe("unexpected server answers (W5 item 8)", () => {
  test("a malformed status answer shows an error instead of crashing", async ({ page }) => {
    const s = await createSecret(page, OPEN, { text: "shape" });
    await page.goto("about:blank");
    await page.route(/\/api\/secrets\/[^/]+$/, (route) =>
      route.request().method() === "GET" ? route.fulfill({ json: { id: "x", ready: "yes", fileSize: -1 } }) : route.continue(),
    );
    await page.goto(s.link);
    await expect(page.getByText(/answer this page doesn't understand/)).toBeVisible();
  });

  test("a proxy's HTML page instead of the config shows an error with a retry", async ({ page }) => {
    // Pages from Hush carry the config; a separately hosted UI loads it.
    await plainShell(page);
    let broken = true;
    await page.route("**/api/config", (route) =>
      broken ? route.fulfill({ status: 200, contentType: "text/html", body: "<html>Sign in to the proxy</html>" }) : route.continue(),
    );
    await page.goto(OPEN + "/");
    await expect(page.getByText(/answer this page doesn't understand/)).toBeVisible();
    broken = false;
    await page.getByRole("button", { name: "Try again" }).click();
    await expect(page.getByLabel("Secret", { exact: true })).toBeVisible();
  });
});
