import { createHash } from "node:crypto";
import type { APIRequestContext, Browser, Page } from "@playwright/test";
import { createSecret, expect, login, openFresh, readNdjson, signInInPage, SSO, test, testBytes, uniqueEmail } from "./fixtures";

interface AuditLine {
  time: string;
  event: string;
  actor: string;
  ip?: string;
  userAgent?: string;
  /** hex(SHA-256(id))[:12]: raw secret/request IDs are capabilities and never logged. */
  secretFingerprint?: string;
  requestFingerprint?: string;
  details?: Record<string, unknown>;
}
interface Hook {
  path: string;
  id: string;
  type: string;
  valid: boolean;
  attempt: number;
  status: number;
  contentType?: string;
  data: Record<string, unknown>;
}

/** The opaque handle the server logs instead of a raw ID (internal/events.Fingerprint). */
const fp = (id: string) => createHash("sha256").update(id).digest("hex").slice(0, 12);

const audit = () => readNdjson<AuditLine>("sso-audit.ndjson");
/** The deliveries e2e/webhook-receiver.mjs received at `path`. */
async function hooks(path = "/hook"): Promise<Hook[]> {
  const all = (await (await fetch("http://127.0.0.1:18409/deliveries")).json()) as Hook[];
  return all.filter((h) => h.path === path);
}

async function metric(request: APIRequestContext, pattern: RegExp): Promise<number> {
  const body = await (await request.get(`${SSO}/metrics`)).text();
  const m = body.match(pattern);
  return m ? Number(m[1]) : 0;
}

async function createRequestAs(page: Page, label: string) {
  await page.goto(SSO + "/request");
  await page.getByLabel("What do you need?").fill(label);
  await page.getByRole("button", { name: "Create request link" }).click();
  const respondLink = await page.getByLabel("Link to send").inputValue();
  return { respondLink, requestId: new URL(respondLink).pathname.split("/").pop()! };
}

async function respond(browser: Browser, link: string, text: string) {
  const responder = await (await browser.newContext()).newPage();
  await responder.goto(link);
  await responder.getByLabel("Secret", { exact: true }).fill(text);
  await responder.getByRole("button", { name: "Encrypt and send" }).click();
  await expect(responder.getByRole("heading", { name: "Sent" })).toBeVisible();
  await responder.context().close();
}

test.describe("audit log, webhooks and metrics (SSO instance)", () => {
  test("a secret's lifecycle is audited and delivered as signed webhooks", async ({ page, browser }) => {
    const email = uniqueEmail("auditor");
    await login(page, email);
    const s = await createSecret(page, SSO, { text: "audited secret" });

    const other = await (await browser.newContext()).newPage();
    await other.goto(s.link);
    await other.getByRole("button", { name: "Reveal secret" }).click();
    await expect(other.getByLabel("Secret content")).toHaveText("audited secret");
    await other.context().close();

    // Audit log (written synchronously).
    const lines = audit();
    const forSecret = lines.filter((l) => l.secretFingerprint === fp(s.id)).map((l) => l.event);
    expect(forSecret).toEqual(["secret.created", "secret.viewed", "secret.deleted"]);
    const created = lines.find((l) => l.secretFingerprint === fp(s.id) && l.event === "secret.created")!;
    expect(created.actor).toBe(email);
    expect(created.ip).toBeTruthy();
    expect(created.userAgent).toBeTruthy();
    expect(Date.parse(created.time)).toBeGreaterThan(Date.now() - 120_000);
    const viewed = lines.find((l) => l.secretFingerprint === fp(s.id) && l.event === "secret.viewed")!;
    expect(viewed.actor).toBe("anonymous"); // recipients never sign in
    const burned = lines.find((l) => l.secretFingerprint === fp(s.id) && l.event === "secret.deleted")!;
    expect(burned.details?.reason).toBe("burned");
    expect(lines.some((l) => l.event === "auth.login" && l.actor === email)).toBe(true);
    // The audit log never contains secret material, nor the raw secret ID (a capability).
    const raw = JSON.stringify(lines);
    expect(raw).not.toContain("audited secret");
    expect(raw).not.toContain(s.id);
    expect(raw).not.toContain(new URL(s.link).hash.slice(1));
    expect(raw).not.toContain("ciphertext");

    // Webhooks are delivered asynchronously, each signed.
    await expect
      .poll(async () => (await hooks()).filter((h) => h.data?.secretFingerprint === fp(s.id)).map((h) => h.type).sort())
      .toEqual(["secret.created", "secret.deleted", "secret.viewed"]);
    const mine = (await hooks()).filter((h) => h.data?.secretFingerprint === fp(s.id));
    expect(mine.every((h) => h.valid && h.status === 204)).toBe(true);
    expect(mine.every((h) => h.contentType?.startsWith("application/json"))).toBe(true);
    expect(new Set(mine.map((h) => h.id)).size).toBe(3); // unique delivery ids
    expect(mine.find((h) => h.type === "secret.created")!.data.actor).toBe(email);
    expect(mine.find((h) => h.type === "secret.deleted")!.data.reason).toBe("burned");
    expect(JSON.stringify(mine)).not.toContain("ciphertext");
    expect(JSON.stringify(mine)).not.toContain("audited secret");
    expect(JSON.stringify(mine)).not.toContain(s.id);
  });

  test("every user-reachable event type is audited", async ({ page, browser, request }) => {
    const email = uniqueEmail("allevents");
    await login(page, email);
    await expect(page.getByText(`Signed in as ${email}`)).toBeVisible();

    // secret.created + secret.file_uploaded, then receipt.viewed, then revoked.
    const file = await createSecret(page, SSO, {
      file: { name: "a.bin", mimeType: "application/octet-stream", buffer: testBytes(2000) },
      multiView: true,
    });
    await openFresh(page, file.trackingLink!);
    await expect(page.getByRole("heading", { name: "Secret status" })).toBeVisible();
    await page.getByRole("button", { name: "Delete secret now" }).click();
    await page.getByRole("button", { name: "Delete secret", exact: true }).click();
    await expect(page.getByText(/Deleted|Revoked/i).first()).toBeVisible();

    // Requests: created, fulfilled; another created and cancelled.
    const r1 = await createRequestAs(page, "events one");
    await respond(browser, r1.respondLink, "answer");
    const r2 = await createRequestAs(page, "events two");
    await page.getByRole("link", { name: "Open inbox" }).click();
    await page.getByRole("button", { name: "Cancel request" }).click();
    await page.getByRole("group", { name: "Confirm cancellation" }).getByRole("button", { name: "Cancel request" }).click();
    await expect(page.getByText("Request cancelled")).toBeVisible();

    // access.denied (CSRF) and auth.logout.
    expect((await request.post(`${SSO}/api/secrets`, { data: {} })).status()).toBe(403);
    await page.goto(SSO + "/");
    await page.getByRole("button", { name: "Sign out" }).click();
    await expect(page.getByRole("link", { name: "Sign in" }).first()).toBeVisible();

    const lines = audit();
    const byFile = lines.filter((l) => l.secretFingerprint === fp(file.id)).map((l) => l.event);
    expect(byFile).toEqual(expect.arrayContaining(["secret.created", "secret.file_uploaded", "receipt.viewed", "secret.deleted"]));
    expect(lines.find((l) => l.secretFingerprint === fp(file.id) && l.event === "secret.deleted")?.details?.reason).toBe("revoked");
    expect(lines.filter((l) => l.requestFingerprint === fp(r1.requestId)).map((l) => l.event)).toEqual(
      expect.arrayContaining(["request.created", "request.fulfilled"]),
    );
    // The reply secret is linked to its request.
    expect(lines.some((l) => l.requestFingerprint === fp(r1.requestId) && l.event === "secret.created" && l.actor === "anonymous")).toBe(true);
    expect(lines.filter((l) => l.requestFingerprint === fp(r2.requestId)).map((l) => l.event)).toEqual(
      expect.arrayContaining(["request.created", "request.cancelled"]),
    );
    expect(lines.some((l) => l.event === "auth.logout" && l.actor === email)).toBe(true);
    expect(lines.some((l) => l.event === "access.denied" && l.details?.reason === "csrf")).toBe(true);
    // Labels are end-to-end encrypted: never in the audit log.
    expect(JSON.stringify(lines)).not.toContain("events one");
  });

  test("denied sign-ins are audited", async ({ page }) => {
    const email = uniqueEmail("denied", "evil.test");
    await signInInPage(page, email);
    await expect(page.getByRole("heading", { name: "Sign-in failed" })).toBeVisible();
    const line = audit().find((l) => l.event === "auth.login_denied" && l.details?.email === email);
    expect(line?.details?.reason).toBe("not_allowed");

    // Unverified email is a separate reason.
    const unverified = uniqueEmail("unv");
    await page.goto(`${SSO}/auth/login?next=/`);
    await page.locator("#email").fill(unverified);
    await page.getByLabel("Email verified").uncheck();
    await page.getByRole("button", { name: "Sign in" }).click();
    await expect(page.getByRole("heading", { name: "Sign-in failed" })).toBeVisible();
    expect(audit().find((l) => l.event === "auth.login_denied" && l.details?.email === unverified)?.details?.reason).toBe("unverified_email");
  });

  test("anonymous creation attempts are audited as login_required", async ({ request }) => {
    const ua = `e2e-anon-${Date.now()}`;
    const r = await request.post(`${SSO}/api/secrets`, {
      headers: { "X-Hush-Client": "1", "User-Agent": ua },
      data: { ciphertext: "AQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", expiresIn: 3600, oneTime: true, passwordProtected: false, hasFile: false, fileSize: 0 },
    });
    expect(r.status()).toBe(401);
    const line = audit().find((l) => l.event === "access.denied" && l.userAgent === ua);
    expect(line?.details?.reason).toBe("login_required");
  });

  test("request lifecycle webhooks", async ({ page, browser }) => {
    await login(page, uniqueEmail("hooks"), "/request");
    const { respondLink, requestId } = await createRequestAs(page, "webhook check");
    await respond(browser, respondLink, "reply");

    await expect
      .poll(async () => (await hooks()).filter((h) => h.data?.requestFingerprint === fp(requestId)).map((h) => h.type))
      .toEqual(expect.arrayContaining(["request.created", "request.fulfilled"]));
    // The reply secret's own lifecycle carries the request id too.
    await expect
      .poll(async () => (await hooks()).filter((h) => h.data?.requestFingerprint === fp(requestId) && h.type === "secret.created").length)
      .toBe(1);
    const forRequest = JSON.stringify((await hooks()).filter((h) => h.data?.requestFingerprint === fp(requestId)));
    expect(forRequest).not.toContain("webhook check");
    expect(forRequest).not.toContain(requestId);
  });

  test("endpoints only receive the events they subscribed to", async ({ page, browser }) => {
    await login(page, uniqueEmail("filter"));
    const s = await createSecret(page, SSO, { text: "filtered", multiView: true });
    const other = await (await browser.newContext()).newPage();
    await other.goto(s.link);
    await other.getByRole("button", { name: "Reveal secret" }).click();
    await expect(other.getByLabel("Secret content")).toHaveText("filtered");
    await other.context().close();

    await expect.poll(async () => (await hooks("/hook-filtered")).filter((h) => h.data?.secretFingerprint === fp(s.id)).map((h) => h.type)).toEqual(["secret.viewed"]);
    // The unfiltered endpoint got everything for the same secret.
    await expect
      .poll(async () => (await hooks("/hook")).filter((h) => h.data?.secretFingerprint === fp(s.id)).map((h) => h.type).sort())
      .toEqual(["secret.created", "secret.viewed"]);
    // Across the whole run, the filtered endpoint never saw anything else.
    expect(new Set((await hooks("/hook-filtered")).map((h) => h.type))).toEqual(
      new Set((await hooks("/hook-filtered")).map((h) => h.type).filter((t) => t === "secret.viewed" || t === "request.cancelled")),
    );
  });

  test("failed deliveries are retried with the same id and signature scheme", async ({ page }) => {
    await login(page, uniqueEmail("retry"), "/request");
    const { requestId } = await createRequestAs(page, "retry me");
    await expect
      .poll(async () => (await hooks("/hook-flaky")).filter((h) => h.data?.requestFingerprint === fp(requestId)).map((h) => [h.attempt, h.status]), { timeout: 15_000 })
      .toEqual([
        [1, 503],
        [2, 204],
      ]);
    const [first, second] = (await hooks("/hook-flaky")).filter((h) => h.data?.requestFingerprint === fp(requestId));
    expect(first!.id).toBe(second!.id);
    expect(first!.valid && second!.valid).toBe(true);
    expect((await hooks("/hook-flaky")).every((h) => h.type === "request.created")).toBe(true);
  });

  test("Prometheus metrics move with activity and never contain identifiers", async ({ page, request }) => {
    const createdRe = /hush_events_total\{event="secret\.created",reason=""\} (\d+)/;
    const burnedRe = /hush_events_total\{event="secret\.deleted",reason="burned"\} (\d+)/;
    const postRe = /hush_http_requests_total\{code="201",method="POST",route="POST \/api\/secrets"\} (\d+)/;
    const before = { created: await metric(request, createdRe), burned: await metric(request, burnedRe), post: await metric(request, postRe) };

    await login(page, uniqueEmail("metrics"));
    const s = await createSecret(page, SSO, { text: "metric" });
    await openFresh(page, s.link);
    await page.getByRole("button", { name: "Reveal secret" }).click();
    await expect(page.getByLabel("Secret content")).toBeVisible();

    // Other tests run in parallel, so counters only need to have grown by at least our share.
    expect(await metric(request, createdRe)).toBeGreaterThanOrEqual(before.created + 1);
    expect(await metric(request, burnedRe)).toBeGreaterThanOrEqual(before.burned + 1);
    expect(await metric(request, postRe)).toBeGreaterThanOrEqual(before.post + 1);

    const body = await (await request.get(`${SSO}/metrics`)).text();
    expect(body).toMatch(/hush_http_request_duration_seconds_bucket/);
    expect(body).not.toContain(s.id);
    expect(body).not.toMatch(/@example\.com/);
    expect(body).not.toContain(new URL(s.link).hash.slice(1));
  });

  test("metrics are off unless enabled", async ({ request }) => {
    // The "open" instance doesn't enable metrics; /metrics falls through to the SPA 404 handling.
    const r = await request.get("http://localhost:18402/metrics");
    expect(await r.text()).not.toContain("hush_events_total");
  });

  test("health check", async ({ request }) => {
    const r = await request.get(`${SSO}/healthz`);
    expect(r.status()).toBe(200);
    expect(await r.text()).toBe("ok");
    expect(r.headers()["cache-control"] ?? "").not.toContain("public");
  });
});
