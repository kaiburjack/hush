// @vitest-environment jsdom
import { act, cleanup, render, screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter, Route, Routes } from "../lib/router";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type { AppConfig } from "../api";
import { ConfigProvider } from "../config";
import { b64uDecode, b64uEncode, type Bytes } from "../crypto/encoding";
import { sealEnvelope } from "../crypto/envelope";
import {
  createResponseKey,
  decodeRespondFragment,
  deriveReplyMac,
  generateRequestKeyPair,
  openRequestLabel,
  openRequestTexts,
  publicKeyFingerprint,
  requestPublicKeyFromPrivate,
} from "../crypto/request";
import { resetStatuses } from "../lib/requestStatus";
import { exportRequest, loadRequest, saveRequest, type StoredRequest } from "../lib/requestStore";
import { fakeServer, testConfig, type FakeServer } from "../test/server";
import { InboxPage } from "./InboxPage";
import { DEFAULT_MAX_LABEL, RequestCreatePage, respondLink, sealRequestText } from "./RequestCreatePage";

let srv: FakeServer;

function mount(path: string, cfg: Partial<AppConfig> = {}) {
  srv.on("GET /api/config", testConfig(cfg));
  window.history.replaceState(null, "", path);
  render(
    <ConfigProvider>
      <MemoryRouter initialEntries={[path]}>
        <Routes>
          <Route path="request" element={<RequestCreatePage />} />
          <Route path="inbox/:id" element={<InboxPage />} />
        </Routes>
      </MemoryRouter>
    </ConfigProvider>,
  );
}

/**
 * Waits for a row's phase pill to show `label`. The pill also holds every other phase label, hidden
 * (StableLabel reserves the widest), so a plain findByText would match before the status is known.
 */
const findPhase = (row: HTMLElement, label: string) => within(row).findByText(label, { ignore: '[aria-hidden="true"], script, style' });

async function storedRequest(id = "req_" + Math.random().toString(36).slice(2, 12)): Promise<{ rec: StoredRequest; kp: Awaited<ReturnType<typeof generateRequestKeyPair>> }> {
  const kp = await generateRequestKeyPair();
  const rec: StoredRequest = {
    v: 2,
    id,
    privateKey: b64uEncode(kp.ecPrivateKeyPkcs8),
    pqSeed: b64uEncode(kp.pqSeed),
    publicKey: b64uEncode(kp.publicKey),
    manageToken: "manage-token-0123456789",
    labelKey: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
    label: "VPN secret",
    createdAt: new Date().toISOString(),
    expiresAt: new Date(Date.now() + 86400e3).toISOString(),
  };
  return { rec, kp };
}

beforeEach(() => {
  resetStatuses();
  localStorage.clear();
  sessionStorage.clear();
  srv = fakeServer();
});
afterEach(() => {
  cleanup();
  vi.useRealTimers();
  vi.unstubAllGlobals();
});

describe("RequestCreatePage", () => {
  it("keeps the private key in this browser and sends only the public key and an encrypted label", async () => {
    srv.on("POST /api/requests", { id: "req_new12345", expiresAt: "2030-01-01T00:00:00Z", manageToken: "mt-secret-token-123456" });
    srv.on("GET /api/requests/req_new12345/response", { status: "open", secretId: null, ephemeralPublicKey: null, fulfilledAt: null });
    mount("/request");
    const create = await screen.findByRole("button", { name: "Create request link" });
    expect((create as HTMLButtonElement).disabled).toBe(true); // empty label
    await userEvent.type(screen.getByLabelText("What do you need?"), "  the prod DB password  ");
    await userEvent.click(create);
    await screen.findByRole("heading", { name: "Your request is ready" });

    const body = srv.calls.find((c) => c.method === "POST")!.body as { publicKey: string; label: string; expiresIn: number; responseExpiresIn: number };
    expect(JSON.stringify(body)).not.toContain("prod DB");
    expect(body.expiresIn).toBe(604800); // longest preset by default
    expect(body.responseExpiresIn).toBe(86400);

    // The hybrid v2 public key (0x02 || P-256 || ML-KEM-768) and both private parts stay here.
    expect(b64uDecode(body.publicKey).length).toBe(1250);
    expect(b64uDecode(body.publicKey)[0]).toBe(2);
    const rec = loadRequest("req_new12345")!;
    expect(rec.v).toBe(2);
    expect(await requestPublicKeyFromPrivate(b64uDecode(rec.privateKey), b64uDecode(rec.pqSeed))).toEqual(b64uDecode(body.publicKey));
    expect(JSON.stringify(srv.calls)).not.toContain(rec.pqSeed);
    expect(JSON.stringify(srv.calls)).not.toContain(rec.privateKey);
    expect(rec).toMatchObject({ label: "the prod DB password", manageToken: "mt-secret-token-123456", publicKey: body.publicKey });
    expect(await openRequestTexts(body.label, (body as { note?: string }).note, b64uDecode(rec.labelKey!))).toEqual({ label: "the prod DB password", note: "" });

    // The link to send pins the public key and carries the label key, nothing else.
    const link = new URL((screen.getByLabelText("Link to send") as HTMLInputElement).value);
    expect(link.pathname).toBe("/r/req_new12345");
    const frag = decodeRespondFragment(link.hash)!;
    expect(frag.fingerprint).toBe(await publicKeyFingerprint(b64uDecode(rec.publicKey)));
    expect(b64uEncode(frag.labelKey!)).toBe(rec.labelKey);
    // Private key and manage token never appear in any link on the page or any request URL.
    const hrefs = Array.from(document.querySelectorAll("a"), (a) => a.getAttribute("href") ?? "").join(" ");
    const urls = srv.calls.map((c) => c.url).join(" ");
    for (const s of [rec.privateKey, rec.manageToken]) {
      expect(hrefs + link.href + urls).not.toContain(s);
    }
    expect(screen.getByRole("link", { name: "Open inbox" }).getAttribute("href")).toBe("/inbox/req_new12345");

    // Export reveals the record for moving to another browser.
    await userEvent.click(screen.getByRole("button", { name: "Export key" }));
    expect(JSON.parse((screen.getByLabelText("Export data") as HTMLTextAreaElement).value)).toEqual(rec);
  });

  it("lists requests stored in this browser with live status, and can forget them", async () => {
    const a = await storedRequest("req_listed01");
    const b = await storedRequest("req_listed02");
    saveRequest({ ...a.rec, label: "first" });
    saveRequest({ ...b.rec, label: "second", collected: true });
    srv.on("GET /api/requests/req_listed01/response", { status: "open", secretId: null, ephemeralPublicKey: null, fulfilledAt: null });
    srv.on("GET /api/requests/req_listed02/response", { status: "fulfilled", secretId: "s", ephemeralPublicKey: "e", fulfilledAt: "2026-01-01T00:00:00Z" });
    mount("/request");
    const first = await screen.findByRole("listitem", { name: "first" });
    const second = screen.getByRole("listitem", { name: "second" });
    expect(await findPhase(first, "Awaiting secret")).toBeTruthy();
    expect(await findPhase(second, "Collected")).toBeTruthy();
    expect(within(second).getByText("Reply opened in this browser")).toBeTruthy();
    // Manage token goes in a header; a collected request is not looked up again.
    const statusCall = srv.calls.find((c) => c.url.endsWith("/req_listed01/response"))!;
    expect(statusCall.headers.get("X-Request-Token")).toBe(a.rec.manageToken);
    expect(srv.calls.some((c) => c.url.endsWith("/req_listed02/response"))).toBe(false);

    // An active request is revoked on the server, not just forgotten.
    srv.on("DELETE /api/requests/req_listed01", () => new Response(null, { status: 204 }));
    await userEvent.click(within(first).getByRole("button", { name: "Revoke" }));
    expect(document.activeElement).toBe(within(first).getByRole("button", { name: "Revoke request" }));
    await userEvent.click(within(first).getByRole("button", { name: "Revoke request" }));
    expect(await findPhase(first, "Revoked")).toBeTruthy();
    expect(loadRequest("req_listed01")?.cancelled).toBe(true);
    // Focus is not lost: it returns to the row's trigger.
    expect(document.activeElement?.textContent).toBe("Forget");

    await userEvent.click(within(second).getByRole("button", { name: "Forget" }));
    await userEvent.click(within(second).getByRole("button", { name: "Forget key" }));
    expect(screen.queryByRole("listitem", { name: "second" })).toBeNull();
    expect(loadRequest("req_listed02")).toBeNull();
    expect(loadRequest("req_listed01")).not.toBeNull();
  });

  it("marks requests the server no longer knows as removed and hides their inbox link", async () => {
    const a = await storedRequest("req_gone0001");
    saveRequest(a.rec);
    mount("/request");
    const row = await screen.findByRole("listitem", { name: "VPN secret" });
    expect(await findPhase(row, "Removed")).toBeTruthy();
    expect(within(row).queryByRole("link", { name: "Open inbox" })).toBeNull();
  });

  it("Replace key pair: a storage failure aborts before the server is told, so the old link keeps working", async () => {
    const a = await storedRequest("req_replace01");
    saveRequest(a.rec);
    srv.on("GET /api/requests/req_replace01/response", { status: "open", secretId: null, ephemeralPublicKey: null, fulfilledAt: null });
    srv.on("PUT /api/requests/req_replace01/key", () => new Response(null, { status: 204 }));
    mount("/request");
    const row = await screen.findByRole("listitem", { name: "VPN secret" });
    await findPhase(row, "Awaiting secret");
    vi.spyOn(Storage.prototype, "setItem").mockImplementation(() => {
      throw new DOMException("full", "QuotaExceededError");
    });
    await userEvent.click(within(row).getByRole("button", { name: "Replace key pair" }));
    await userEvent.click(within(row).getByRole("button", { name: "Replace keys" }));
    expect(await within(row).findByText(/couldn't store the new keys/)).toBeTruthy();
    expect(srv.count("PUT /api/requests/req_replace01/key")).toBe(0);
    expect(loadRequest("req_replace01")).toEqual(a.rec);
  });

  it("Replace key pair: a refused PUT keeps the old keys, and Export still has the keys the server uses", async () => {
    const a = await storedRequest("req_replace02");
    saveRequest(a.rec);
    srv.on("GET /api/requests/req_replace02/response", { status: "open", secretId: null, ephemeralPublicKey: null, fulfilledAt: null });
    srv.on("PUT /api/requests/req_replace02/key", () => Response.json({ error: "nope", code: "conflict" }, { status: 409 }));
    srv.on("GET /api/requests/req_replace02", {
      id: "req_replace02", label: "", publicKey: a.rec.publicKey, expiresAt: a.rec.expiresAt, status: "open", requestedBy: null,
    });
    mount("/request");
    const row = await screen.findByRole("listitem", { name: "VPN secret" });
    await findPhase(row, "Awaiting secret");
    await userEvent.click(within(row).getByRole("button", { name: "Replace key pair" }));
    await userEvent.click(within(row).getByRole("button", { name: "Replace keys" }));
    expect(await within(row).findByText(/didn't accept the new key/)).toBeTruthy();
    expect(srv.count("PUT /api/requests/req_replace02/key")).toBe(1);
    expect(loadRequest("req_replace02")).toEqual(a.rec);
    await userEvent.click(within(row).getByRole("button", { name: "Export" }));
    expect(JSON.parse((within(row).getByLabelText("Export data") as HTMLTextAreaElement).value)).toEqual(a.rec);
  });

  it("Replace key pair: success stores and exports the new keys, which the server received", async () => {
    const a = await storedRequest("req_replace03");
    saveRequest(a.rec);
    srv.on("GET /api/requests/req_replace03/response", { status: "open", secretId: null, ephemeralPublicKey: null, fulfilledAt: null });
    let sent = "";
    srv.on("PUT /api/requests/req_replace03/key", ({ body }) => {
      sent = (body as { publicKey: string }).publicKey;
      // The browser stored the new keys before telling the server.
      expect(loadRequest("req_replace03")?.publicKey).toBe(sent);
      return new Response(null, { status: 204 });
    });
    mount("/request");
    const row = await screen.findByRole("listitem", { name: "VPN secret" });
    await findPhase(row, "Awaiting secret");
    await userEvent.click(within(row).getByRole("button", { name: "Replace key pair" }));
    await userEvent.click(within(row).getByRole("button", { name: "Replace keys" }));
    expect(await within(row).findByText(/New keys are in place/)).toBeTruthy();
    const stored = loadRequest("req_replace03")!;
    expect(stored.publicKey).toBe(sent);
    expect(stored.publicKey).not.toBe(a.rec.publicKey);
    const pub = await requestPublicKeyFromPrivate(b64uDecode(stored.privateKey), b64uDecode(stored.pqSeed));
    expect(b64uEncode(pub)).toBe(sent);
  });

  it("counts note length in code points and rejects control characters", async () => {
    mount("/request", { features: { ...testConfig().features, maxNoteLength: 3 } });
    await userEvent.type(await screen.findByLabelText("What do you need?"), "x");
    const note = screen.getByLabelText(/^Note/);
    await userEvent.type(note, "😀😀😀");
    expect(screen.getByText("3 / 3")).toBeTruthy();
    const create = screen.getByRole("button", { name: "Create request link" }) as HTMLButtonElement;
    expect(create.disabled).toBe(false);
    await userEvent.type(note, "x");
    expect(screen.getByText(/at most 3 characters/)).toBeTruthy();
    expect(create.disabled).toBe(true);
    await userEvent.clear(note);
    await userEvent.type(note, "a");
    // A control character can only arrive by paste.
    await userEvent.click(note);
    await userEvent.paste("\u0007");
    expect(screen.getByRole("alert").textContent).toMatch(/control characters/);
    expect(create.disabled).toBe(true);
  });

  it("always seals the label (even an empty one) with a label key that travels in the link", async () => {
    const empty = await sealRequestText("", "");
    expect(empty.label).not.toBe("");
    expect(empty.labelKey.length).toBe(32);
    expect(empty.note).toBe("");
    expect(await openRequestLabel(empty.label, empty.labelKey)).toBe("");
    // A wrong key can't open it: the server can't replace the label with its own.
    const other = await sealRequestText("", "");
    await expect(openRequestLabel(empty.label, other.labelKey)).rejects.toThrow();
    const withNote = await sealRequestText("label", "note");
    expect(await openRequestTexts(withNote.label, withNote.note, withNote.labelKey)).toEqual({ label: "label", note: "note" });

    const { rec } = await storedRequest("req_sealed01");
    const link = await respondLink({ ...rec, labelKey: b64uEncode(empty.labelKey) }, "https://h.example");
    expect(b64uEncode(decodeRespondFragment(new URL(link).hash)!.labelKey!)).toBe(b64uEncode(empty.labelKey));
  });

  it("every created request stores a label key and links with it", async () => {
    srv.on("POST /api/requests", { id: "req_new22222", expiresAt: "2030-01-01T00:00:00Z", manageToken: "mt-secret-token-123456" });
    srv.on("GET /api/requests/req_new22222/response", { status: "open", secretId: null, ephemeralPublicKey: null, fulfilledAt: null });
    mount("/request");
    await userEvent.type(await screen.findByLabelText("What do you need?"), "x");
    await userEvent.click(screen.getByRole("button", { name: "Create request link" }));
    await screen.findByRole("heading", { name: "Your request is ready" });
    const rec = loadRequest("req_new22222")!;
    expect(rec.labelKey).toBeTruthy();
    expect((screen.getByLabelText("Link to send") as HTMLInputElement).value).toMatch(/#[A-Za-z0-9_-]{43}\.[A-Za-z0-9_-]{43}$/);
  });

  it("limits the label in code points (default 100, or features.maxLabelLength)", async () => {
    expect(DEFAULT_MAX_LABEL).toBe(100);
    mount("/request");
    const box = await screen.findByLabelText("What do you need?");
    const create = screen.getByRole("button", { name: "Create request link" }) as HTMLButtonElement;
    await userEvent.click(box);
    await userEvent.paste("😀".repeat(100)); // 200 UTF-16 units
    expect(screen.getByText("100 / 100")).toBeTruthy();
    expect(create.disabled).toBe(false);
    await userEvent.paste("密");
    expect(screen.getByText("101 / 100")).toBeTruthy();
    expect(screen.getByRole("alert").textContent).toMatch(/at most 100 characters/);
    expect(create.disabled).toBe(true);
    cleanup();
    mount("/request", { features: { ...testConfig().features, maxLabelLength: 3 } });
    await userEvent.type(await screen.findByLabelText("What do you need?"), "abcd");
    expect(screen.getByText("4 / 3")).toBeTruthy();
    expect((screen.getByRole("button", { name: "Create request link" }) as HTMLButtonElement).disabled).toBe(true);
  });

  it("is unavailable when requests are disabled or the server is read-only", async () => {
    mount("/request", { features: { ...testConfig().features, requests: false } });
    expect(await screen.findByText(/turned off on this server/)).toBeTruthy();
    cleanup();
    mount("/request", { features: { ...testConfig().features, readOnly: true } });
    await screen.findByRole("heading", { name: "Request a secret" });
    expect(screen.queryByRole("button", { name: "Create request link" })).toBeNull();
  });
});

describe("InboxPage", () => {
  it("without a stored key, explains and offers import (and checks the import)", async () => {
    const { rec } = await storedRequest("req_import01");
    srv.on("GET /api/requests/req_import01/response", { status: "open", secretId: null, ephemeralPublicKey: null, fulfilledAt: null });
    mount("/inbox/req_import01");
    expect(await screen.findByRole("heading", { name: "Inbox key missing" })).toBeTruthy();
    const box = screen.getByLabelText("Paste export data");

    // Wrong request id.
    const other = await storedRequest("req_other001");
    await userEvent.click(box);
    await userEvent.paste(exportRequest(other.rec));
    await userEvent.click(screen.getByRole("button", { name: "Import" }));
    expect(await screen.findByText("That export belongs to a different request.")).toBeTruthy();

    // Mismatched key pair, a mismatched ML-KEM seed alone, and a mismatched P-256 key alone.
    for (const bad of [
      { ...rec, publicKey: other.rec.publicKey },
      { ...rec, pqSeed: other.rec.pqSeed },
      { ...rec, privateKey: other.rec.privateKey },
    ]) {
      await userEvent.clear(box);
      await userEvent.click(box);
      await userEvent.paste(exportRequest(bad));
      await userEvent.click(screen.getByRole("button", { name: "Import" }));
      expect(await screen.findByText(/don't belong together/)).toBeTruthy();
      expect(loadRequest(rec.id)).toBeNull();
    }

    // An old v1 export is refused with an explanation.
    const { pqSeed: _drop, ...v1 } = rec;
    await userEvent.clear(box);
    await userEvent.click(box);
    await userEvent.paste(JSON.stringify({ ...v1, v: 1, publicKey: b64uEncode(b64uDecode(rec.publicKey).subarray(1, 66)) }));
    await userEvent.click(screen.getByRole("button", { name: "Import" }));
    expect(await screen.findByText(/older version/)).toBeTruthy();
    expect(loadRequest(rec.id)).toBeNull();

    // The real thing.
    await userEvent.clear(box);
    await userEvent.click(box);
    await userEvent.paste(exportRequest(rec));
    await userEvent.click(screen.getByRole("button", { name: "Import" }));
    expect(await screen.findByRole("heading", { name: "Request inbox" })).toBeTruthy();
    expect(loadRequest(rec.id)).toEqual(rec);
  });

  it("refuses imports the server doesn't recognise", async () => {
    const { rec } = await storedRequest("req_unknown1");
    mount("/inbox/req_unknown1");
    await userEvent.click(await screen.findByLabelText("Paste export data"));
    await userEvent.paste(exportRequest(rec));
    await userEvent.click(screen.getByRole("button", { name: "Import" }));
    expect(await screen.findByText(/doesn't know that request/)).toBeTruthy();
    expect(loadRequest(rec.id)).toBeNull();
  });

  it("decrypts the reply with the stored private key and records that it was collected", async () => {
    const { rec, kp } = await storedRequest("req_reply001");
    saveRequest(rec);
    const { linkKey, responseKeyMaterial } = await createResponseKey(rec.id, kp.publicKey);
    const replyMac = await deriveReplyMac(b64uDecode(rec.labelKey), rec.id, responseKeyMaterial);
    const { envelope } = await sealEnvelope({ v: 1, type: "text", text: "the answer", replyMac }, linkKey);
    srv.on("GET /api/requests/req_reply001/response", { status: "fulfilled", secretId: "resp_secret1", ephemeralPublicKey: b64uEncode(responseKeyMaterial), fulfilledAt: "2026-01-01T00:00:00Z" });
    srv.on("GET /api/secrets/resp_secret1", { id: "resp_secret1", oneTime: true, hasFile: false, fileSize: 0, passwordProtected: false, expiresAt: "2030-01-01T00:00:00Z", ready: true });
    srv.on("POST /api/secrets/resp_secret1/open", { ciphertext: b64uEncode(envelope), oneTime: true, hasFile: false, fileSize: 0, passwordProtected: false, downloadUrl: null, downloadToken: null });
    mount("/inbox/req_reply001");
    await userEvent.click(await screen.findByRole("button", { name: "Reveal reply" }));
    expect((await screen.findByLabelText("Secret content")).textContent).toBe("the answer");
    expect(loadRequest(rec.id)?.collected).toBe(true);
  });

  // §1.4: a reply the requester's key opens, but without a valid MAC under the link's label key
  // (made by someone who had only the request ID, or swapped in by the server), is never shown.
  it.each([
    ["no MAC", async () => undefined],
    ["a MAC under another label key", async (_lk: Bytes, id: string, m: Bytes) => deriveReplyMac(new Uint8Array(32).fill(9), id, m)],
    ["a MAC for another request", async (lk: Bytes, _id: string, m: Bytes) => deriveReplyMac(lk, "req_another1", m)],
    ["a MAC over other key material", async (lk: Bytes, id: string, m: Bytes) => deriveReplyMac(lk, id, Uint8Array.from(m, (b, i) => (i === 5 ? b ^ 1 : b)))],
    ["a malformed MAC", async () => "not-a-mac"],
    ["a MAC that isn't a string", async () => 42 as unknown as string],
  ])("refuses a reply with %s: nothing of it is shown", async (_n, mac) => {
    const { rec, kp } = await storedRequest("req_forged01");
    saveRequest(rec);
    const { linkKey, responseKeyMaterial } = await createResponseKey(rec.id, kp.publicKey);
    const replyMac = await mac(b64uDecode(rec.labelKey), rec.id, responseKeyMaterial);
    const payload = { v: 1, type: "text", text: "attacker-chosen password", ...(replyMac === undefined ? {} : { replyMac }) };
    const { envelope } = await sealEnvelope(payload as Parameters<typeof sealEnvelope>[0], linkKey);
    srv.on("GET /api/requests/req_forged01/response", { status: "fulfilled", secretId: "resp_forged1", ephemeralPublicKey: b64uEncode(responseKeyMaterial), fulfilledAt: null });
    srv.on("GET /api/secrets/resp_forged1", { id: "resp_forged1", oneTime: true, hasFile: false, fileSize: 0, passwordProtected: false, expiresAt: "2030-01-01T00:00:00Z", ready: true });
    srv.on("POST /api/secrets/resp_forged1/open", { ciphertext: b64uEncode(envelope), oneTime: true, hasFile: false, fileSize: 0, passwordProtected: false, downloadUrl: null, downloadToken: null });
    mount("/inbox/req_forged01");
    await userEvent.click(await screen.findByRole("button", { name: "Reveal reply" }));
    expect(await screen.findByText("This reply can't be verified")).toBeTruthy();
    expect(screen.getByText(/may be forged/)).toBeTruthy();
    expect(screen.queryByText(/attacker-chosen/)).toBeNull();
    expect(screen.queryByLabelText("Secret content")).toBeNull();
    // Handed out by the server all the same (a one-time secret): the inbox doesn't offer it again.
    expect(loadRequest(rec.id)?.collected).toBe(true);
  });

  it("a tampered ML-KEM ciphertext fails cleanly: the reply doesn't open", async () => {
    const { rec, kp } = await storedRequest("req_tamper01");
    saveRequest(rec);
    const { linkKey, responseKeyMaterial } = await createResponseKey(rec.id, kp.publicKey);
    const { envelope } = await sealEnvelope({ v: 1, type: "text", text: "the answer" }, linkKey);
    const tampered = responseKeyMaterial.slice();
    tampered[700]! ^= 0x40; // inside the 1088-byte ML-KEM ciphertext
    srv.on("GET /api/requests/req_tamper01/response", { status: "fulfilled", secretId: "resp_secret2", ephemeralPublicKey: b64uEncode(tampered), fulfilledAt: null });
    srv.on("GET /api/secrets/resp_secret2", { id: "resp_secret2", oneTime: true, hasFile: false, fileSize: 0, passwordProtected: false, expiresAt: "2030-01-01T00:00:00Z", ready: true });
    srv.on("POST /api/secrets/resp_secret2/open", { ciphertext: b64uEncode(envelope), oneTime: true, hasFile: false, fileSize: 0, passwordProtected: false, downloadUrl: null, downloadToken: null });
    mount("/inbox/req_tamper01");
    await userEvent.click(await screen.findByRole("button", { name: "Reveal reply" }));
    expect(await screen.findByText(/decryption key doesn't match/)).toBeTruthy();
    expect(screen.queryByText("the answer")).toBeNull();
    expect(screen.queryByLabelText("Secret content")).toBeNull();
  });

  it("explains that a request stored by the old (v1) version can't be opened", async () => {
    const { rec } = await storedRequest("req_legacy01");
    const { pqSeed: _drop, ...v1 } = rec;
    localStorage.setItem("hush:req:" + rec.id, JSON.stringify({ ...v1, v: 1, publicKey: b64uEncode(b64uDecode(rec.publicKey).subarray(1, 66)) }));
    srv.on("GET /api/requests/req_legacy01/response", { status: "open", secretId: null, ephemeralPublicKey: null, fulfilledAt: null });
    mount("/inbox/req_legacy01");
    expect(await screen.findByRole("heading", { name: "Request from an older version" })).toBeTruthy();
    expect(screen.queryByLabelText("Paste export data")).toBeNull();
  });

  it("reports reply key material of the wrong size as damaged by the server", async () => {
    const { rec } = await storedRequest("req_badkey01");
    saveRequest(rec);
    srv.on("GET /api/requests/req_badkey01/response", { status: "fulfilled", secretId: "s1234567", ephemeralPublicKey: b64uEncode(new Uint8Array(65)), fulfilledAt: null });
    mount("/inbox/req_badkey01");
    expect(await screen.findByText(/the key the server sent for it is damaged/)).toBeTruthy();
  });

  it("reports a stored key this browser can't use", async () => {
    const { rec } = await storedRequest("req_badkey02");
    const other = await generateRequestKeyPair();
    const { responseKeyMaterial } = await createResponseKey("req_badkey02", other.publicKey);
    // The stored private key is damaged (valid base64url, not a PKCS#8 key).
    saveRequest({ ...rec, privateKey: b64uEncode(new Uint8Array(40)) });
    srv.on("GET /api/requests/req_badkey02/response", { status: "fulfilled", secretId: "s1234567", ephemeralPublicKey: b64uEncode(responseKeyMaterial), fulfilledAt: null });
    mount("/inbox/req_badkey02");
    expect(await screen.findByText(/can't decrypt the reply/)).toBeTruthy();
  });

  it("polls every 15 s while waiting, and cancellation needs confirmation", async () => {
    vi.useFakeTimers({ toFake: ["setInterval", "clearInterval"] });
    const { rec } = await storedRequest("req_poll0001");
    saveRequest(rec);
    srv.on("GET /api/requests/req_poll0001/response", { status: "open", secretId: null, ephemeralPublicKey: null, fulfilledAt: null });
    mount("/inbox/req_poll0001");
    await screen.findByRole("heading", { name: "No reply yet" });
    const route = "GET /api/requests/req_poll0001/response";
    const before = srv.count(route);
    await act(async () => {
      vi.advanceTimersByTime(15_000);
    });
    expect(srv.count(route)).toBe(before + 1);
    await act(async () => {
      vi.advanceTimersByTime(30_000);
    });
    expect(srv.count(route)).toBe(before + 3);

    srv.on("DELETE /api/requests/req_poll0001", () => new Response(null, { status: 204 }));
    await userEvent.click(screen.getByRole("button", { name: "Cancel request" }));
    expect(srv.count("DELETE /api/requests/req_poll0001")).toBe(0);
    await userEvent.click(screen.getByRole("button", { name: "Keep it" }));
    await userEvent.click(screen.getByRole("button", { name: "Cancel request" }));
    srv.on(route, { status: "cancelled", secretId: null, ephemeralPublicKey: null, fulfilledAt: null });
    await userEvent.click(within(screen.getByRole("group", { name: "Confirm cancellation" })).getByRole("button", { name: "Cancel request" }));
    expect(await screen.findByText("Request cancelled")).toBeTruthy();
    const del = srv.calls.find((c) => c.method === "DELETE")!;
    expect(del.headers.get("X-Request-Token")).toBe(rec.manageToken);
    expect(del.headers.get("X-Hush-Client")).toBe("1");
    expect(loadRequest(rec.id)?.cancelled).toBe(true);
    // No more polling once closed.
    const n = srv.count(route);
    await act(async () => {
      vi.advanceTimersByTime(60_000);
    });
    expect(srv.count(route)).toBe(n);
  });

  it("shows expired and gone requests", async () => {
    const { rec } = await storedRequest("req_expired1");
    saveRequest(rec);
    srv.on("GET /api/requests/req_expired1/response", { status: "expired", secretId: null, ephemeralPublicKey: null, fulfilledAt: null });
    mount("/inbox/req_expired1");
    expect(await screen.findByText("Request expired")).toBeTruthy();
    cleanup();
    const gone = await storedRequest("req_gone0002");
    saveRequest(gone.rec);
    mount("/inbox/req_gone0002");
    expect(await screen.findByText("This request is gone")).toBeTruthy();
  });
});
