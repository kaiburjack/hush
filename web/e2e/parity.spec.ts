/**
 * Yopass-parity features (DESIGN §4) against real servers:
 *   PARITY (18406): restricted recipients, emailed codes, notifications via hush-smtp-sink,
 *                   API tokens, logout through the IdP's end_session, links_url, legal links.
 *   STRICT (18407): require_for_all and every policy flag forced.
 */
import type { Browser, Page } from "@playwright/test";
import { b64uEncode } from "../src/crypto/encoding";
import { generateLinkKey, sealEnvelope } from "../src/crypto/envelope";
import { PARITY, PARITY_LINKS, STRICT, expect, readNdjson, replyAuth, test, uniqueEmail } from "./fixtures";

interface Mail {
  from: string;
  to: string[];
  subject: string;
  text: string;
  raw: string;
}

/** Waits for a mail to `to` matching `subject` in the sink's file. */
async function mailTo(to: string, subject: RegExp, timeout = 15_000): Promise<Mail> {
  const deadline = Date.now() + timeout;
  for (;;) {
    const m = readNdjson<Mail>("mails.ndjson").find((x) => x.to.some((t) => t.toLowerCase() === to.toLowerCase()) && subject.test(x.subject));
    if (m) return m;
    if (Date.now() > deadline) throw new Error(`no mail to ${to} matching ${subject}`);
    await new Promise((r) => setTimeout(r, 200));
  }
}
const mailsTo = (to: string) => readNdjson<Mail>("mails.ndjson").filter((x) => x.to.some((t) => t.toLowerCase() === to.toLowerCase()));

/** Mock-IdP sign-in on `origin`; lands on `next`. */
async function signIn(page: Page, origin: string, email: string, next = "/") {
  await page.goto(`${origin}/auth/login?next=${encodeURIComponent(next)}`);
  await expect(page.getByRole("heading", { name: "Mock sign-in" })).toBeVisible();
  await page.locator("#email").fill(email);
  await page.getByRole("button", { name: "Sign in" }).click();
}

async function fresh(browser: Browser) {
  return (await browser.newContext()).newPage();
}

interface Made {
  link: string;
  /** The same link on the browsing origin (cookies live there). */
  local: string;
  id: string;
  tracking: string | null;
}

async function create(page: Page, opts: { text: string; recipient?: string; requireAuth?: boolean; notify?: string }): Promise<Made> {
  await page.goto(PARITY + "/");
  await page.getByLabel("Secret", { exact: true }).fill(opts.text);
  if (opts.recipient) await page.getByLabel(/Restrict to recipient/).fill(opts.recipient);
  if (opts.requireAuth) await page.getByRole("switch", { name: "Require sign-in to open" }).check();
  if (opts.notify !== undefined) {
    await page.getByRole("switch", { name: "Email me when it's opened" }).check();
    if (opts.notify) await page.getByLabel(/Label for the email/).fill(opts.notify);
  }
  await page.getByRole("button", { name: "Encrypt and create link" }).click();
  await expect(page.getByRole("heading", { name: "Your link is ready" })).toBeVisible();
  const link = await page.getByLabel("Secret link").inputValue();
  const tracking = page.getByLabel("Tracking link");
  return {
    link,
    local: link.replace(PARITY_LINKS, PARITY),
    id: new URL(link).pathname.split("/").pop()!,
    tracking: (await tracking.count()) ? await tracking.inputValue() : null,
  };
}

test.describe("parity instance", () => {
  test("share links use links_url; footer shows the legal links", async ({ page, browser }) => {
    await signIn(page, PARITY, uniqueEmail("links"));
    await expect(page.getByRole("link", { name: "Privacy notice" })).toHaveAttribute("href", "https://privacy.example.com/notice");
    await expect(page.getByRole("link", { name: "Imprint" })).toHaveAttribute("href", "https://imprint.example.com/");
    const s = await create(page, { text: "via links_url" });
    expect(s.link.startsWith(`${PARITY_LINKS}/s/`)).toBe(true);
    // The tracking link stays on the app's own origin.
    expect(s.tracking!.startsWith(`${PARITY}/receipt#`)).toBe(true);
    const r = await fresh(browser);
    await r.goto(s.link);
    await r.getByRole("button", { name: "Reveal secret" }).click();
    await expect(r.getByLabel("Secret content")).toHaveText("via links_url");
    await r.context().close();
  });

  test("restricted: the recipient signs in and opens; another user is refused without burning it", async ({ page, browser }) => {
    const recipient = uniqueEmail("bob");
    await signIn(page, PARITY, uniqueEmail("alice"));
    const s = await create(page, { text: "for bob only", recipient });
    await expect(page.getByText(`Only ${recipient} can open it`, { exact: false })).toBeVisible();

    // Another account: refused, nothing consumed.
    const carol = await fresh(browser);
    await signIn(carol, PARITY, uniqueEmail("carol"));
    await carol.goto(s.local);
    await expect(carol.getByText("Only the intended recipient")).toBeVisible();
    await carol.getByRole("button", { name: "Reveal secret" }).click();
    await expect(carol.getByRole("heading", { name: "This secret is for someone else" })).toBeVisible();
    await expect(carol.getByRole("button", { name: "Sign out and use another account" })).toBeVisible();
    await carol.context().close();

    // Signed out: the gate sends the recipient to sign in and back here, key intact.
    const bob = await fresh(browser);
    await bob.goto(s.local);
    await expect(bob.getByRole("heading", { name: "This secret is for a specific person" })).toBeVisible();
    await bob.getByRole("main").getByRole("link", { name: "Sign in" }).click();
    await expect(bob.getByRole("heading", { name: "Mock sign-in" })).toBeVisible();
    await bob.locator("#email").fill(recipient);
    await bob.getByRole("button", { name: "Sign in" }).click();
    await expect(bob).toHaveURL(new RegExp(`/s/${s.id}$`));
    await bob.getByRole("button", { name: "Reveal secret" }).click();
    await expect(bob.getByLabel("Secret content")).toHaveText("for bob only");
    await bob.context().close();

    // The tracking page shows who opened it and how.
    await page.goto(s.tracking!);
    await expect(page.getByText(`By ${recipient} (signed in)`)).toBeVisible();
  });

  test("restricted: the sender may open their own secret", async ({ page }) => {
    await signIn(page, PARITY, uniqueEmail("self"));
    const s = await create(page, { text: "mine to check", recipient: uniqueEmail("someone") });
    await page.goto("about:blank");
    await page.goto(s.local);
    await page.getByRole("button", { name: "Reveal secret" }).click();
    await expect(page.getByLabel("Secret content")).toHaveText("mine to check");
  });

  test("restricted: an outside recipient opens with an emailed code", async ({ page, browser }) => {
    const outsider = uniqueEmail("guest", "partner.test");
    await signIn(page, PARITY, uniqueEmail("sender"));
    const s = await create(page, { text: "for the partner", recipient: outsider });

    const r = await fresh(browser);
    await r.goto(s.local);
    await r.getByText("No account here? Get a code by email").click();
    // A wrong address gets the same answer and no mail.
    const wrong = uniqueEmail("nobody", "partner.test");
    await r.getByLabel("Your email address").fill(wrong);
    await r.getByRole("button", { name: "Email me a code" }).click();
    await expect(r.getByLabel("Code from the email")).toBeVisible();
    await r.getByRole("button", { name: "Use another address or resend" }).click();
    await r.getByLabel("Your email address").fill(outsider);
    await r.getByRole("button", { name: "Email me a code" }).click();
    const mail = await mailTo(outsider, /code/i);
    const code = /\b(\d{6})\b/.exec(mail.text)![1]!;
    expect(mail.text).not.toContain(s.id);
    expect(mailsTo(wrong)).toEqual([]);

    const input = r.getByLabel("Code from the email");
    await expect(input).toHaveAttribute("inputmode", "numeric");
    await expect(input).toHaveAttribute("autocomplete", "one-time-code");
    await input.fill(code === "000000" ? "111111" : "000000");
    await r.getByRole("button", { name: "Open with code" }).click();
    await expect(r.getByText(/isn't right or has expired/)).toBeVisible();
    await input.fill(code);
    await r.getByRole("button", { name: "Open with code" }).click();
    await expect(r.getByLabel("Secret content")).toHaveText("for the partner");
    await r.context().close();

    await page.goto(s.tracking!);
    await expect(page.getByText(`By ${outsider} (verified by an emailed code)`)).toBeVisible();
  });

  test("require sign-in to open: anonymous visitors are sent through sign-in and back", async ({ page, browser }) => {
    await signIn(page, PARITY, uniqueEmail("ra-sender"));
    const s = await create(page, { text: "members only", requireAuth: true });
    await expect(page.getByText("Recipients must sign in before they can open it.")).toBeVisible();

    const r = await fresh(browser);
    await r.goto(s.local);
    await expect(r.getByRole("heading", { name: "Sign in to open this secret" })).toBeVisible();
    // The API refuses too, and nothing is consumed.
    expect((await r.request.post(`${PARITY}/api/secrets/${s.id}/open`, { headers: { "X-Hush-Client": "1" } })).status()).toBe(401);
    await r.getByRole("main").getByRole("link", { name: "Sign in" }).click();
    await r.locator("#email").fill(uniqueEmail("member"));
    await r.getByRole("button", { name: "Sign in" }).click();
    await r.getByRole("button", { name: "Reveal secret" }).click();
    await expect(r.getByLabel("Secret content")).toHaveText("members only");
    await r.context().close();
  });

  test("notification mail on first view: label, no link, no id, no key", async ({ page, browser }) => {
    const sender = uniqueEmail("notify");
    await signIn(page, PARITY, sender);
    const s = await create(page, { text: "watch me", notify: "staging db" });
    await expect(page.getByText(/We'll email .* when it's first opened/)).toBeVisible();
    const key = new URL(s.link).hash.slice(1);

    const r = await fresh(browser);
    await r.goto(s.link);
    await r.getByRole("button", { name: "Reveal secret" }).click();
    await expect(r.getByLabel("Secret content")).toHaveText("watch me");
    await r.context().close();

    const mail = await mailTo(sender, /your secret was viewed/);
    expect(mail.text).toContain("staging db");
    for (const leak of [s.id, key, "/s/", "watch me"]) expect(mail.raw).not.toContain(leak);
  });

  test("request notification and encrypted note", async ({ page, browser }) => {
    const sender = uniqueEmail("req-notify");
    await signIn(page, PARITY, sender);
    await page.goto(PARITY + "/request");
    await page.getByLabel("What do you need?").fill("vpn password");
    await page.getByLabel(/^Note/).fill("the one for the Berlin office");
    await expect(page.getByText("29 / 200")).toBeVisible();
    await page.getByRole("switch", { name: "Email me when the secret is provided" }).check();
    await page.getByRole("button", { name: "Create request link" }).click();
    const link = await page.getByLabel("Link to send").inputValue();
    expect(link.startsWith(`${PARITY_LINKS}/r/`)).toBe(true);

    const r = await fresh(browser);
    await r.goto(link);
    await expect(r.getByText("the one for the Berlin office")).toBeVisible();
    await r.getByLabel("Secret", { exact: true }).fill("hunter2");
    await r.getByRole("button", { name: "Encrypt and send" }).click();
    await expect(r.getByRole("heading", { name: "Sent" })).toBeVisible();
    await r.context().close();

    const mail = await mailTo(sender, /your request was answered/);
    for (const leak of ["hunter2", "/r/", "Berlin"]) expect(mail.raw).not.toContain(leak);
    // The nav badge shows the waiting reply.
    await page.goto(PARITY + "/request");
    await expect(page.getByRole("link", { name: /^Requests\s*, 1 reply waiting$/ })).toBeVisible();
  });

  test("replace key pair: the old link stops working, the new one works", async ({ page, browser }) => {
    await signIn(page, PARITY, uniqueEmail("rekey"));
    await page.goto(PARITY + "/request");
    await page.getByLabel("What do you need?").fill("rekey me");
    await page.getByRole("button", { name: "Create request link" }).click();
    const oldLink = (await page.getByLabel("Link to send").inputValue()).replace(PARITY_LINKS, PARITY);
    const id = new URL(oldLink).pathname.split("/").pop()!;
    const stored = () => page.evaluate((k) => JSON.parse(localStorage.getItem(k)!), `hush:req:${id}`);
    const before = await stored();
    await page.goto(PARITY + "/request");
    const row = page.getByRole("listitem", { name: "rekey me" });
    await row.getByRole("button", { name: "Replace key pair" }).click();
    await row.getByRole("button", { name: "Replace keys" }).click();
    await expect(row.getByText(/the old one no longer works/)).toBeVisible();
    const newLink = (await row.getByLabel("Link to send").inputValue()).replace(PARITY_LINKS, PARITY);
    expect(newLink).not.toBe(oldLink);
    expect(newLink).toMatch(/#[A-Za-z0-9_-]{43}\.[A-Za-z0-9_-]{43}$/);
    // Both private parts (P-256 key and ML-KEM seed) are replaced, and the server has the new hybrid key.
    const after = await stored();
    expect(after.v).toBe(2);
    expect(after.privateKey).not.toBe(before.privateKey);
    expect(after.pqSeed).not.toBe(before.pqSeed);
    expect(after.publicKey).not.toBe(before.publicKey);
    // The label key (and so the reply token) is unchanged by the rotation.
    expect(after.labelKey).toBe(before.labelKey);
    const auth = await replyAuth(after.labelKey);
    expect((await (await page.request.get(`${PARITY}/api/requests/${id}`, { headers: auth })).json()).publicKey).toBe(after.publicKey);

    const r = await fresh(browser);
    await r.goto(oldLink);
    await expect(r.getByText("This request may have been tampered with")).toBeVisible();
    await expect(r.getByRole("button", { name: "Encrypt and send" })).toHaveCount(0);
    await r.goto("about:blank");
    await r.goto(newLink);
    await r.getByLabel("Secret", { exact: true }).fill("rekeyed");
    await r.getByRole("button", { name: "Encrypt and send" }).click();
    await expect(r.getByRole("heading", { name: "Sent" })).toBeVisible();
    await r.context().close();
    await row.getByRole("link", { name: "Open inbox" }).click();
    await page.getByRole("button", { name: "Reveal reply" }).click();
    await expect(page.getByLabel("Secret content")).toHaveText("rekeyed");
  });

  test("API token can create a secret; it can't open restricted ones", async ({ request, page }) => {
    const key = generateLinkKey();
    const { envelope } = await sealEnvelope({ v: 1, type: "text", text: "from CI" }, key);
    const body = { ciphertext: b64uEncode(envelope), expiresIn: 3600, oneTime: true, passwordProtected: false, hasFile: false, fileSize: 0 };
    const auth = { Authorization: "Bearer e2e-api-token-0123456789", "X-Hush-Client": "1" };
    expect((await request.post(`${PARITY}/api/secrets`, { data: body, headers: { "X-Hush-Client": "1" } })).status()).toBe(401);
    expect((await request.post(`${PARITY}/api/secrets`, { data: body, headers: { ...auth, Authorization: "Bearer wrong-token-000000000" } })).status()).toBe(401);
    const res = await request.post(`${PARITY}/api/secrets`, { data: body, headers: auth });
    expect(res.status()).toBe(201);
    const { id } = await res.json();
    await page.goto(`${PARITY}/s/${id}#${b64uEncode(key)}`);
    await page.getByRole("button", { name: "Reveal secret" }).click();
    await expect(page.getByLabel("Secret content")).toHaveText("from CI");

    // Restricted secrets can't be opened with the token.
    const r = await request.post(`${PARITY}/api/secrets`, { data: { ...body, recipient: "someone@example.com" }, headers: auth });
    if (r.status() === 201) {
      const rid = (await r.json()).id;
      expect([401, 403]).toContain((await request.post(`${PARITY}/api/secrets/${rid}/open`, { headers: auth })).status());
    } else {
      expect(r.status()).toBe(400);
    }
  });

  test("logout goes through the identity provider's end_session and back", async ({ page }) => {
    await signIn(page, PARITY, uniqueEmail("bye"));
    const endSession: string[] = [];
    page.on("request", (r) => {
      if (/end_session|logout/.test(r.url()) && r.url().includes("mock-oidc")) endSession.push(r.url());
    });
    await page.getByRole("button", { name: "Sign out" }).click();
    await expect(page.getByRole("banner").getByRole("link", { name: "Sign in" })).toBeVisible();
    expect(endSession.length).toBeGreaterThan(0);
    expect(decodeURIComponent(endSession[0]!)).toContain(`post_logout_redirect_uri=${PARITY}/`);
    expect((await page.request.get(`${PARITY}/api/config`).then((r) => r.json())).user).toBeNull();
  });
});

test.describe("strict instance (require_for_all + forced policy)", () => {
  test("everything needs a session", async ({ page, request }) => {
    expect((await request.get(`${STRICT}/api/secrets/AAAAAAAAAAAAAAAAAAAAAA`)).status()).toBe(401);
    await page.goto(STRICT + "/");
    await expect(page.getByRole("main").getByRole("link", { name: "Sign in" })).toBeVisible();
    await page.goto(`${STRICT}/s/AAAAAAAAAAAAAAAAAAAAAA#${b64uEncode(generateLinkKey())}`);
    await expect(page.getByRole("heading", { name: "Sign in to open this secret" })).toBeVisible();
  });

  test("policy UI: fixed expiry, one-time, generated keys, link and key separately; flags hide help, theme and name", async ({ page, browser }) => {
    await signIn(page, STRICT, uniqueEmail("policy"));
    await expect(page.getByLabel("Secret", { exact: true })).toBeVisible();
    await expect(page.getByRole("link", { name: "Strict Hush" })).toBeVisible();
    await expect(page.locator(".brand-name")).toHaveCount(0);
    await expect(page.getByRole("link", { name: "Help" })).toHaveCount(0);
    await expect(page.getByLabel("Color theme")).toHaveCount(0);
    await expect(page.getByText("1 hour")).toBeVisible();
    await expect(page.getByText("(set by this server)")).toBeVisible();
    const oneTime = page.getByRole("switch", { name: "Delete after the first view" });
    await expect(oneTime).toBeChecked();
    await expect(oneTime).toBeDisabled();
    await expect(page.getByRole("switch", { name: "Require a password" })).toHaveCount(0);
    await expect(page.getByRole("switch", { name: "Send the key separately" })).toHaveCount(0);
    await expect(page.getByRole("switch", { name: "Read receipt" })).not.toBeChecked();

    await page.getByLabel("Secret", { exact: true }).fill("strict secret");
    await page.getByRole("button", { name: "Encrypt and create link" }).click();
    const link = await page.getByLabel("Link", { exact: true }).inputValue();
    const key = await page.getByLabel("Decryption key").inputValue();
    expect(link).not.toContain("#");
    await expect(page.getByLabel("Secret link")).toHaveCount(0);
    await page.goto(STRICT + "/help");
    await expect(page.getByRole("heading", { level: 1 })).not.toHaveText(/How .* works/);

    const r = await fresh(browser);
    await signIn(r, STRICT, uniqueEmail("reader"), new URL(link).pathname);
    await r.getByLabel("Decryption key").fill(key);
    await r.getByRole("button", { name: "Reveal secret" }).click();
    await expect(r.getByLabel("Secret content")).toHaveText("strict secret");
    await r.context().close();
  });
});
