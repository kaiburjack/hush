/** Secret-request edge cases: races, closed states, limits and the inbox's live updates. */
import type { Browser, Page } from "@playwright/test";
import { b64uEncode } from "../src/crypto/encoding";
import { generateLinkKey } from "../src/crypto/envelope";
import { deriveReplyVerifier, generateRequestKeyPair } from "../src/crypto/request";
import { OPEN, expect, openFresh, test } from "./fixtures";

async function createRequest(page: Page, label: string) {
  await page.goto(OPEN + "/request");
  await page.getByLabel("What do you need?").fill(label);
  await page.getByRole("button", { name: "Create request link" }).click();
  const respondLink = await page.getByLabel("Link to send").inputValue();
  return { respondLink, id: new URL(respondLink).pathname.split("/").pop()! };
}

async function responder(browser: Browser, link: string) {
  const p = await (await browser.newContext()).newPage();
  await p.goto(link);
  await expect(p.getByRole("button", { name: "Encrypt and send" })).toBeVisible();
  return p;
}

test.describe("secret request edge cases", () => {
  test("two responders racing: exactly one reply is accepted, the other is told clearly", async ({ page, browser }) => {
    const { respondLink } = await createRequest(page, "race");
    const [a, b] = await Promise.all([responder(browser, respondLink), responder(browser, respondLink)]);
    await a.getByLabel("Secret", { exact: true }).fill("from A");
    await b.getByLabel("Secret", { exact: true }).fill("from B");
    await Promise.all([
      a.getByRole("button", { name: "Encrypt and send" }).click(),
      b.getByRole("button", { name: "Encrypt and send" }).click(),
    ]);
    const outcome = async (p: Page) => {
      const sent = p.getByRole("heading", { name: "Sent" });
      const refused = p.getByRole("alert").filter({ hasText: /no longer accepting responses/ });
      await expect(sent.or(refused)).toBeVisible();
      return (await sent.count()) > 0 ? "sent" : "refused";
    };
    const results = [await outcome(a), await outcome(b)].sort();
    expect(results).toEqual(["refused", "sent"]);
    const winner = (await a.getByRole("heading", { name: "Sent" }).count()) ? "from A" : "from B";
    // The loser's text is still in the form, so they don't lose what they typed.
    const loser = winner === "from A" ? b : a;
    await expect(loser.getByLabel("Secret", { exact: true })).toHaveValue(winner === "from A" ? "from B" : "from A");
    await a.context().close();
    await b.context().close();

    // The requester gets the winner's reply.
    await page.getByRole("link", { name: "Open inbox" }).click();
    await page.getByRole("button", { name: "Reveal reply" }).click();
    await expect(page.getByLabel("Secret content")).toHaveText(winner);
  });

  test("the inbox notices a reply without a reload (polling)", async ({ page, browser }) => {
    test.setTimeout(60_000);
    const { respondLink } = await createRequest(page, "poll me");
    await page.getByRole("link", { name: "Open inbox" }).click();
    await expect(page.getByRole("heading", { name: "No reply yet" })).toBeVisible();
    const r = await responder(browser, respondLink);
    await r.getByLabel("Secret", { exact: true }).fill("live");
    await r.getByRole("button", { name: "Encrypt and send" }).click();
    await expect(r.getByRole("heading", { name: "Sent" })).toBeVisible();
    await r.context().close();
    // "Check now" is immediate; automatic polling happens every 15 s (covered in unit tests).
    await page.getByRole("button", { name: "Check now" }).click();
    await expect(page.getByRole("button", { name: "Reveal reply" })).toBeVisible();
  });

  test("an expired request is shown as closed to the responder and in the inbox", async ({ page, browser }) => {
    const { respondLink, id } = await createRequest(page, "too late");
    // Expiry takes at least a minute on real servers; simulate the server's answer.
    const r = await (await browser.newContext()).newPage();
    await r.route(`**/api/requests/${id}`, async (route) => {
      const res = await route.fetch();
      await route.fulfill({ response: res, json: { ...(await res.json()), status: "expired" } });
    });
    await r.goto(respondLink);
    await expect(r.getByText("This request is closed")).toBeVisible();
    await expect(r.getByText("This request expired.")).toBeVisible();
    await expect(r.getByRole("button", { name: "Encrypt and send" })).toHaveCount(0);
    await r.context().close();

    await page.route(`**/api/requests/${id}/response`, async (route) => {
      const res = await route.fetch();
      await route.fulfill({ response: res, json: { ...(await res.json()), status: "expired" } });
    });
    await page.goto(`${OPEN}/inbox/${id}`);
    await expect(page.getByText("Request expired", { exact: true })).toBeVisible();
    await expect(page.getByText("Nobody replied before the request expired.")).toBeVisible();
  });

  test("the label is limited (in code points) and the counter shows it", async ({ page }) => {
    await page.goto(OPEN + "/request");
    const box = page.getByLabel("What do you need?");
    await box.fill("y".repeat(60));
    await expect(page.getByText("60 / 100")).toBeVisible();
    await box.fill("z".repeat(150));
    await expect(page.getByText("150 / 100")).toBeVisible();
    await expect(page.getByRole("alert")).toContainText("at most 100 characters");
    await expect(page.getByRole("button", { name: "Create request link" })).toBeDisabled();
  });

  test("a whitespace-only label can't be submitted", async ({ page }) => {
    await page.goto(OPEN + "/request");
    await page.getByLabel("What do you need?").fill("   \n  ");
    await expect(page.getByRole("button", { name: "Create request link" })).toBeDisabled();
  });

  test("request expiry choices are sent", async ({ page }) => {
    await page.goto(OPEN + "/request");
    await page.getByLabel("What do you need?").fill("expiry choices");
    await page.getByLabel("Request link works for").selectOption({ label: "1 day" });
    await page.getByLabel("Keep the reply for").selectOption({ label: "1 hour" });
    const req = page.waitForRequest((r) => r.url().endsWith("/api/requests") && r.method() === "POST");
    await page.getByRole("button", { name: "Create request link" }).click();
    expect((await req).postDataJSON()).toMatchObject({ expiresIn: 86400, responseExpiresIn: 3600 });
  });

  test("the reply is one-time: once collected it can't be opened again, even by the requester", async ({ page, browser }) => {
    const { respondLink, id } = await createRequest(page, "one shot");
    const r = await responder(browser, respondLink);
    await r.getByLabel("Secret", { exact: true }).fill("only once");
    await r.getByRole("button", { name: "Encrypt and send" }).click();
    await expect(r.getByRole("heading", { name: "Sent" })).toBeVisible();
    await r.context().close();

    await page.goto(`${OPEN}/inbox/${id}`);
    await page.getByRole("button", { name: "Reveal reply" }).click();
    await expect(page.getByLabel("Secret content")).toHaveText("only once");
    await openFresh(page, `${OPEN}/inbox/${id}`);
    await expect(page.getByRole("heading", { name: "This reply isn't available" })).toBeVisible();
    // The local list remembers that it was opened here.
    await page.goto(OPEN + "/request");
    await expect(page.getByRole("listitem", { name: "one shot" }).getByText("Reply opened in this browser")).toBeVisible();
  });

  test("the request API rejects malformed input", async ({ request }) => {
    const post = (data: object) => request.post(`${OPEN}/api/requests`, { headers: { "X-Hush-Client": "1" }, data });
    // A valid hybrid key, so each rejection below is about the field under test.
    const kp = await generateRequestKeyPair();
    const pub = b64uEncode(kp.publicKey);
    const replyVerifier = await deriveReplyVerifier(generateLinkKey());
    expect((await post({ publicKey: pub, replyVerifier, label: "", expiresIn: 3600, responseExpiresIn: 3600 })).status()).toBe(201);
    // The reply verifier is required: without it no responder could ever be let in (§1.4).
    expect((await post({ publicKey: pub, label: "", expiresIn: 3600, responseExpiresIn: 3600 })).status()).toBe(400);
    expect((await post({ publicKey: pub, replyVerifier: "AAAA", label: "", expiresIn: 3600, responseExpiresIn: 3600 })).status()).toBe(400);
    expect((await post({ publicKey: "AAAA", label: "", expiresIn: 3600, responseExpiresIn: 3600 })).status()).toBe(400);
    // The old P-256-only key format is refused (DESIGN §1.4: no v1 compatibility).
    const v1 = await post({ publicKey: b64uEncode(kp.publicKey.subarray(1, 66)), label: "", expiresIn: 3600, responseExpiresIn: 3600 });
    expect(v1.status()).toBe(400);
    expect((await v1.json()).error).toMatch(/ML-KEM-768/);
    expect((await post({ publicKey: pub, label: "plaintext label", expiresIn: 3600, responseExpiresIn: 3600 })).status()).toBe(400);
    expect((await post({ publicKey: pub, label: "", expiresIn: 1, responseExpiresIn: 3600 })).status()).toBe(400);
    // Responses need a valid ephemeral key and envelope.
    const resp = await request.post(`${OPEN}/api/requests/AAAAAAAAAAAAAAAAAAAAAA/response`, {
      headers: { "X-Hush-Client": "1" },
      data: { ciphertext: "AQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", ephemeralPublicKey: "AAAA", hasFile: false, fileSize: 0 },
    });
    expect([400, 404]).toContain(resp.status());
    // Managing a request needs its token.
    expect((await request.get(`${OPEN}/api/requests/AAAAAAAAAAAAAAAAAAAAAA/response`)).status()).toBeGreaterThanOrEqual(400);
  });
});
