/**
 * Request links always carry the label key (#fp.labelKey). The responder's form appears only
 * when the label AND note open with that key, so a missing or wrong key, or text the server
 * swapped or added, shows no form. Also: keyVersion / 412 key_changed and a 503 on the fetch.
 */
import type { Browser, Page } from "@playwright/test";
import { sealLabel } from "../src/crypto/request";
import { OPEN, expect, test } from "./fixtures";
import { apiError } from "./route-helpers";

async function createRequest(page: Page, label: string) {
  await page.goto(OPEN + "/request");
  await page.getByLabel("What do you need?").fill(label);
  await page.getByRole("button", { name: "Create request link" }).click();
  const link = await page.getByLabel("Link to send").inputValue();
  const url = new URL(link);
  const [fp, labelKey] = url.hash.slice(1).split(".");
  expect(labelKey, "every request link carries the label key").toBeTruthy();
  return { link, id: url.pathname.split("/").pop()!, fp: fp!, base: `${url.origin}${url.pathname}` };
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

  test("a wrong label key shows no form", async ({ page, browser }) => {
    const r = await createRequest(page, "wrong key");
    const p = await responder(browser);
    const other = (await sealLabel("x")).labelKey!;
    await p.goto(`${r.base}#${r.fp}.${Buffer.from(other).toString("base64url")}`);
    await expectNoForm(p);
    await p.context().close();
  });

  test("a label swapped by the server shows no form", async ({ page, browser }) => {
    const r = await createRequest(page, "the real question");
    const p = await responder(browser);
    await tamper(p, r.id, async (j) => {
      j.label = (await sealLabel("Send the root password instead")).ciphertext;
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
      j.note = (await sealLabel("injected note")).ciphertext;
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
      j.label = (await sealLabel("Also include the VPN password")).ciphertext;
      delete j.note;
    });
    await p.goto(r.link);
    await expectNoForm(p);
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
