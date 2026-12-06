/**
 * Request links always carry the label key (#fp.labelKey). The responder's form appears only
 * when the label AND note open with that key, so a missing or wrong key, or text the server
 * swapped or added, shows no form. Also: keyVersion / 412 key_changed and a 503 on the fetch.
 *
 * Reply authorisation (DESIGN §1.4): the label key gives the reply token (X-Reply-Token), without
 * which the server treats the request as unknown, and the MAC in the reply, without which the
 * requester's inbox refuses it.
 */
import type { Browser, Page } from "@playwright/test";
import { b64uDecode, b64uEncode } from "../src/crypto/encoding";
import { sealEnvelope } from "../src/crypto/envelope";
import { createResponseKey, deriveReplyMac, deriveReplyToken, sealRequestTexts } from "../src/crypto/request";
import { OPEN, PARITY, expect, test, uniqueEmail } from "./fixtures";
import { apiError } from "./route-helpers";

async function createRequest(page: Page, label: string) {
  await page.goto(OPEN + "/request");
  await page.getByLabel("What do you need?").fill(label);
  await page.getByRole("button", { name: "Create request link" }).click();
  const link = await page.getByLabel("Link to send").inputValue();
  const url = new URL(link);
  const [fp, labelKey] = url.hash.slice(1).split(".");
  expect(labelKey, "every request link carries the label key").toBeTruthy();
  return { link, id: url.pathname.split("/").pop()!, fp: fp!, labelKey: labelKey!, base: `${url.origin}${url.pathname}` };
}

async function responder(browser: Browser) {
  return (await browser.newContext()).newPage();
}

/** Rewrites the public request the server returns. */
async function tamper(p: Page, id: string, change: (r: Record<string, unknown>) => Promise<void>) {
  await p.route(`**/api/requests/${id}`, async (route) => {
    if (route.request().method() !== "GET") return route.continue();
    const res = await route.fetch();
    const json = (await res.json()) as Record<string, unknown>;
    await change(json);
    await route.fulfill({ response: res, json });
  });
}

async function expectNoForm(p: Page) {
  await expect(p.getByRole("heading", { name: "Send a secret" })).toBeVisible();
  await expect(p.getByText("This request link is incomplete")).toBeVisible();
  await expect(p.getByText(/Ask the person who asked you for the full link/)).toBeVisible();
  await expect(p.getByRole("button", { name: "Encrypt and send" })).toHaveCount(0);
  await expect(p.getByLabel("Secret", { exact: true })).toHaveCount(0);
}

test.describe("request link integrity", () => {
  test("a link without the label key shows no form", async ({ page, browser }) => {
    const r = await createRequest(page, "no key please");
    const p = await responder(browser);
    await p.goto(`${r.base}#${r.fp}`);
    await expectNoForm(p);
    await p.context().close();
  });

  test("a link without the label key asks the server nothing", async ({ page, browser }) => {
    const r = await createRequest(page, "no key, no token");
    const p = await responder(browser);
    const reads: string[] = [];
    p.on("request", (q) => q.url().includes(`/api/requests/${r.id}`) && reads.push(q.url()));
    await p.goto(`${r.base}#${r.fp}`);
    await expectNoForm(p);
    expect(reads).toEqual([]);
    await p.context().close();
  });

  test("a wrong label key gives a wrong reply token: the server knows no such request", async ({ page, browser }) => {
    const r = await createRequest(page, "wrong key");
    const p = await responder(browser);
    const other = (await sealRequestTexts("x", "")).labelKey;
    const got = p.waitForResponse((q) => q.url().endsWith(`/api/requests/${r.id}`));
    await p.goto(`${r.base}#${r.fp}.${Buffer.from(other).toString("base64url")}`);
    const res = await got;
    expect(res.status()).toBe(404);
    expect(res.request().headers()["x-reply-token"]).toBe(await deriveReplyToken(other));
    await expect(p.getByText("This request doesn't exist")).toBeVisible();
    await expect(p.getByRole("button", { name: "Encrypt and send" })).toHaveCount(0);
    await expect(p.getByText("wrong key")).toHaveCount(0);
    await p.context().close();
  });

  test("a label swapped by the server shows no form", async ({ page, browser }) => {
    const r = await createRequest(page, "the real question");
    const p = await responder(browser);
    await tamper(p, r.id, async (j) => {
      j.label = (await sealRequestTexts("Send the root password instead", "")).label;
    });
    await p.goto(r.link);
    await expectNoForm(p);
    await expect(p.getByText("Send the root password instead")).toHaveCount(0);
    await p.context().close();
  });

  test("a note added or swapped by the server shows no form", async ({ page, browser }) => {
    const r = await createRequest(page, "label only");
    const p = await responder(browser);
    await tamper(p, r.id, async (j) => {
      j.note = (await sealRequestTexts("injected note", "")).label;
    });
    await p.goto(r.link);
    await expectNoForm(p);
    await p.context().close();
  });

  test("a label added by the server where there was none shows no form", async ({ page, browser }) => {
    const r = await createRequest(page, "x");
    const p = await responder(browser);
    // As if the request had no label: the server sends one sealed under a key it chose.
    await tamper(p, r.id, async (j) => {
      j.label = (await sealRequestTexts("Also include the VPN password", "")).label;
      delete j.note;
    });
    await p.goto(r.link);
    await expectNoForm(p);
    await p.context().close();
  });

  /** A request with a label and a note (notes are on in the parity instance, which needs a sign-in). */
  async function createRequestWithNote(page: Page) {
    await page.goto(`${PARITY}/auth/login?next=/request`);
    await page.locator("#email").fill(uniqueEmail("bound-texts"));
    await page.getByRole("button", { name: "Sign in" }).click();
    await page.getByLabel("What do you need?").fill("the real label");
    await page.getByLabel(/^Note/).fill("the real note");
    await page.getByRole("button", { name: "Create request link" }).click();
    const link = await page.getByLabel("Link to send").inputValue();
    return { link, id: new URL(link).pathname.split("/").pop()! };
  }

  test("label and note swapped by the server show no form", async ({ page, browser }) => {
    const r = await createRequestWithNote(page);
    const p = await responder(browser);
    await tamper(p, r.id, async (j) => {
      [j.label, j.note] = [j.note, j.label];
    });
    await p.goto(r.link);
    await expectNoForm(p);
    await expect(p.getByText("the real note")).toHaveCount(0);
    await p.context().close();
  });

  test("a note dropped by the server shows no form", async ({ page, browser }) => {
    const r = await createRequestWithNote(page);
    const p = await responder(browser);
    await tamper(p, r.id, async (j) => {
      delete j.note;
    });
    await p.goto(r.link);
    await expectNoForm(p);
    await expect(p.getByText("the real label")).toHaveCount(0);
    await p.context().close();
  });

  test("the untouched request shows the form and the label", async ({ page, browser }) => {
    const r = await createRequest(page, "all good");
    const p = await responder(browser);
    await p.goto(r.link);
    await expect(p.getByText("all good")).toBeVisible();
    await expect(p.getByRole("button", { name: "Encrypt and send" })).toBeVisible();
    await p.context().close();
  });
});

test.describe("reply authorisation", () => {
  test("the responder sends the reply token in a header (never the URL); the reply carries the MAC", async ({ page, browser }) => {
    const r = await createRequest(page, "token check");
    const token = await deriveReplyToken(b64uDecode(r.labelKey));
    const p = await responder(browser);
    const seen: { method: string; url: string; token?: string }[] = [];
    p.on("request", (q) => {
      if (q.url().includes("/api/")) seen.push({ method: q.method(), url: q.url(), token: q.headers()["x-reply-token"] });
    });
    await p.goto(r.link);
    await p.getByLabel("Secret", { exact: true }).fill("tokened reply");
    await p.getByRole("button", { name: "Encrypt and send" }).click();
    await expect(p.getByRole("heading", { name: "Sent" })).toBeVisible();
    const mine = seen.filter((c) => c.url.includes(`/api/requests/${r.id}`));
    expect(mine.map((c) => c.method)).toEqual(["GET", "POST"]);
    for (const c of mine) expect(c.token).toBe(token);
    expect(seen.some((c) => c.url.includes(token))).toBe(false);
    await p.context().close();
    // The requester's inbox verifies the MAC and shows the reply.
    await page.goto(`${OPEN}/inbox/${r.id}`);
    await page.getByRole("button", { name: "Reveal reply" }).click();
    await expect(page.getByLabel("Secret content")).toHaveText("tokened reply");
  });

  test("a reply sent without the reply token is refused, and nothing arrives", async ({ page, browser }) => {
    const r = await createRequest(page, "strip the token");
    const p = await responder(browser);
    let status = 0;
    await p.route(`**/api/requests/${r.id}/response`, async (route) => {
      const headers = { ...route.request().headers() };
      delete headers["x-reply-token"];
      const res = await route.fetch({ headers });
      status = res.status();
      await route.fulfill({ response: res });
    });
    await p.goto(r.link);
    await p.getByLabel("Secret", { exact: true }).fill("never delivered");
    await p.getByRole("button", { name: "Encrypt and send" }).click();
    await expect.poll(() => status).toBe(404);
    await expect(p.getByText("That wasn't found. It may have expired or been deleted.")).toBeVisible();
    await expect(p.getByRole("heading", { name: "Sent" })).toHaveCount(0);
    await p.context().close();
    await page.goto(OPEN + "/request");
    await expect(page.getByRole("listitem", { name: "strip the token" }).getByText("Awaiting secret")).toBeVisible();
  });

  test("the inbox refuses a reply without a valid MAC (one the server swapped in)", async ({ page }) => {
    const r = await createRequest(page, "forged reply");
    const rec = await page.evaluate((k) => JSON.parse(localStorage.getItem(k)!), `hush:req:${r.id}`);
    // Sealed to the requester's key (public), but without the link's label key: no valid MAC.
    const { linkKey, responseKeyMaterial } = await createResponseKey(r.id, b64uDecode(rec.publicKey));
    const forgedMac = await deriveReplyMac(new Uint8Array(32).fill(7), r.id, responseKeyMaterial);
    const { envelope } = await sealEnvelope({ v: 1, type: "text", text: "attacker-chosen password", replyMac: forgedMac }, linkKey);
    const created = await page.request.post(`${OPEN}/api/secrets`, {
      headers: { "X-Hush-Client": "1" },
      data: { ciphertext: b64uEncode(envelope), expiresIn: 3600, oneTime: true, passwordProtected: false, hasFile: false, fileSize: 0 },
    });
    expect(created.status()).toBe(201);
    const secretId = (await created.json()).id as string;
    await page.route(`**/api/requests/${r.id}/response`, async (route) => {
      if (route.request().method() !== "GET") return route.continue();
      const res = await route.fetch();
      const json = { ...(await res.json()), status: "fulfilled", secretId, ephemeralPublicKey: b64uEncode(responseKeyMaterial), fulfilledAt: new Date().toISOString() };
      await route.fulfill({ response: res, json });
    });
    await page.goto(`${OPEN}/inbox/${r.id}`);
    await page.getByRole("button", { name: "Reveal reply" }).click();
    await expect(page.getByText("This reply can't be verified")).toBeVisible();
    await expect(page.getByText(/may be forged/)).toBeVisible();
    await expect(page.getByText("attacker-chosen password")).toHaveCount(0);
    await expect(page.getByLabel("Secret content")).toHaveCount(0);
  });
});

test.describe("request replies and the server's key", () => {
  test("keyVersion from the fetch is sent; 412 key_changed asks for a new link and nothing is retried", async ({ page, browser }) => {
    const r = await createRequest(page, "key version");
    const p = await responder(browser);
    await tamper(p, r.id, async (j) => {
      j.keyVersion = 7;
    });
    const bodies: Record<string, unknown>[] = [];
    await p.route(`**/api/requests/${r.id}/response`, async (route) => {
      bodies.push(route.request().postDataJSON() as Record<string, unknown>);
      await apiError(412, "key_changed")(route);
    });
    await p.goto(r.link);
    await p.getByLabel("Secret", { exact: true }).fill("for the old key");
    await p.getByRole("button", { name: "Encrypt and send" }).click();
    await expect(p.getByText("The requester replaced their key. Ask them for a new link.")).toBeVisible();
    await expect(p.getByRole("button", { name: "Send again" })).toHaveCount(0);
    await p.waitForTimeout(1500);
    expect(bodies).toHaveLength(1);
    expect(bodies[0]!.keyVersion).toBe(7);
    await p.context().close();
    // The request is still open for the requester.
    await page.goto(OPEN + "/request");
    await expect(page.getByText("Awaiting secret").first()).toBeVisible();
  });

  test("a storage outage (503) on the request fetch is a retryable error, not 'doesn't exist'", async ({ page, browser }) => {
    const r = await createRequest(page, "outage");
    const p = await responder(browser);
    let n = 0;
    await p.route(`**/api/requests/${r.id}`, async (route) => {
      n++;
      return apiError(503, "unavailable", { "Retry-After": "1" })(route);
    });
    await p.goto(r.link);
    await expect(p.getByText(/temporarily unavailable/)).toBeVisible({ timeout: 15_000 });
    await expect(p.getByText("This request doesn't exist")).toHaveCount(0);
    expect(n).toBe(3); // the GET was retried automatically, honouring Retry-After
    await p.unroute(`**/api/requests/${r.id}`);
    await p.getByRole("button", { name: "Try again" }).click();
    await expect(p.getByRole("button", { name: "Encrypt and send" })).toBeVisible();
    await p.context().close();
  });
});
