// @vitest-environment jsdom
import { cleanup, render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter, Route, Routes } from "react-router";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { fireEvent } from "@testing-library/react";
import type { AppConfig, PublicRequest } from "../api";
import { ConfigProvider } from "../config";
import { b64uDecode, b64uEncode, concatBytes } from "../crypto/encoding";
import { openEnvelope } from "../crypto/envelope";
import {
  encodeRespondFragment,
  generateRequestKeyPair,
  publicKeyFingerprint,
  deriveReplyToken,
  recoverResponseKey,
  sealRequestTexts,
  verifyReplyMac,
  type RequestKeyPair,
} from "../crypto/request";
import { fakeServer, testConfig, type FakeServer } from "../test/server";
import { RespondPage } from "./RespondPage";

const ID = "req_ABCDEFGH";
let srv: FakeServer;
let kp: RequestKeyPair;

async function setup(
  opts: { label?: string; note?: string; fragment?: (fp: string, labelKey: Uint8Array | null) => string; req?: Partial<PublicRequest>; config?: Partial<AppConfig> } = {},
) {
  const sealed = await sealRequestTexts(opts.label ?? "Please send the staging password", opts.note ?? "");
  const { label: ciphertext, labelKey } = sealed;
  const fp = await publicKeyFingerprint(kp.publicKey);
  const frag = opts.fragment ? opts.fragment(fp, labelKey) : encodeRespondFragment(fp, labelKey);
  srv.on("GET /api/config", testConfig(opts.config));
  srv.on(`GET /api/requests/${ID}`, {
    id: ID,
    label: ciphertext,
    ...(sealed.note ? { note: sealed.note } : {}),
    publicKey: b64uEncode(kp.publicKey),
    expiresAt: new Date(Date.now() + 86400e3).toISOString(),
    status: "open",
    requestedBy: "alice@example.com",
    ...opts.req,
  } satisfies PublicRequest);
  window.history.replaceState(null, "", `/r/${ID}${frag ? "#" + frag : ""}`);
  render(
    <ConfigProvider>
      <MemoryRouter initialEntries={[`/r/${ID}`]}>
        <Routes>
          <Route path="r/:id" element={<RespondPage />} />
        </Routes>
      </MemoryRouter>
    </ConfigProvider>,
  );
  return { labelKey };
}

beforeEach(async () => {
  sessionStorage.clear();
  srv = fakeServer();
  kp ??= await generateRequestKeyPair();
});
afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

describe("RespondPage", () => {
  it("verifies the key fingerprint, decrypts the label, and encrypts the reply to the requester", async () => {
    srv.on(`POST /api/requests/${ID}/response`, { secretId: "resp_1234567", uploadToken: null });
    const { labelKey } = await setup();
    expect(await screen.findByRole("heading", { name: "alice@example.com is asking for a secret" })).toBeTruthy();
    expect(await screen.findByText("Please send the staging password")).toBeTruthy();
    expect(screen.queryByText(/isn't signed in/)).toBeNull();
    // Fragment is stripped from the address bar.
    expect(window.location.hash).toBe("");

    await userEvent.type(screen.getByLabelText("Secret", { exact: true }), "hunter2");
    await userEvent.click(screen.getByRole("button", { name: "Encrypt and send" }));
    const sent = await screen.findByRole("heading", { name: "Sent" });
    // Focus lands on the new view's heading (announced), not on <body>.
    await waitFor(() => expect(document.activeElement).toBe(sent));

    const post = srv.calls.find((c) => c.method === "POST")!;
    // The reply token from the link's label key, in a header (never the URL), on both calls (§1.4).
    const token = await deriveReplyToken(labelKey);
    const get = srv.calls.find((c) => c.method === "GET" && c.url.endsWith(`/api/requests/${ID}`))!;
    expect(get.headers.get("X-Reply-Token")).toBe(token);
    expect(post.headers.get("X-Reply-Token")).toBe(token);
    expect(srv.calls.some((c) => c.url.includes(token))).toBe(false);
    const body = post.body as { ciphertext: string; ephemeralPublicKey: string; hasFile: boolean; fileSize: number };
    expect(post.headers.get("X-Hush-Client")).toBe("1");
    expect(body).toMatchObject({ hasFile: false, fileSize: 0 });
    expect(JSON.stringify(body)).not.toContain("hunter2");
    // The requester (and only the requester) can decrypt it.
    const material = b64uDecode(body.ephemeralPublicKey);
    expect(material.length).toBe(1154); // 0x02 || ephemeral P-256 || ML-KEM-768 ciphertext
    expect(material[0]).toBe(2);
    const k = await recoverResponseKey(ID, kp.ecPrivateKeyPkcs8, kp.pqSeed, material);
    const { payload } = await openEnvelope(b64uDecode(body.ciphertext), k);
    expect(payload).toMatchObject({ v: 1, type: "text", text: "hunter2" });
    // With the MAC the requester checks, over this request and the reply's key material.
    await verifyReplyMac(labelKey, ID, material, payload.replyMac);
    await expect(verifyReplyMac(labelKey, "req_OTHERONE", material, payload.replyMac)).rejects.toThrow();
    expect(Object.keys(payload)).toEqual(["v", "type", "text", "replyMac"]);
  });

  it("a signed-out responder gets the anonymous text limit, and is told signing in allows more", async () => {
    srv.on(`POST /api/requests/${ID}/response`, { secretId: "resp_1234567", uploadToken: null });
    const limits = { ...testConfig().limits, maxSecretBytes: 300, maxSecretBytesSignedIn: 1000 };
    await setup({ config: { limits, auth: { ...testConfig().auth, enabled: true } } });
    const ta = await screen.findByLabelText("Secret", { exact: true });
    // 300 B of envelope: less the envelope's own 77 B and the reply MAC's 57 B.
    fireEvent.change(ta, { target: { value: "x".repeat(166) } });
    expect(screen.queryByRole("alert")).toBeNull();
    // Over the anonymous limit (the server would answer 413): refused in the form.
    fireEvent.change(ta, { target: { value: "x".repeat(167) } });
    expect(screen.getByRole("alert").textContent).toBe(
      "This text is 167 B. The limit is 166 B; share it as a file instead. Sign in to share up to 866 B of text.",
    );
    expect(ta.getAttribute("aria-invalid")).toBe("true");
    await userEvent.click(screen.getByRole("button", { name: "Encrypt and send" }));
    expect(srv.count(`POST /api/requests/${ID}/response`)).toBe(0);
  });

  it("a signed-in responder gets the full limit, with no sign-in hint", async () => {
    const limits = { ...testConfig().limits, maxSecretBytes: 1000, maxSecretBytesSignedIn: 1000 };
    await setup({
      config: { limits, auth: { ...testConfig().auth, enabled: true }, user: { email: "b@example.com", name: "B" } as AppConfig["user"] },
    });
    const ta = await screen.findByLabelText("Secret", { exact: true });
    fireEvent.change(ta, { target: { value: "x".repeat(500) } });
    expect(screen.queryByRole("alert")).toBeNull();
    fireEvent.change(ta, { target: { value: "x".repeat(867) } });
    expect(screen.getByRole("alert").textContent).toMatch(/The limit is 866 B; share it as a file instead\.$/);
  });

  it("an older server without maxSecretBytesSignedIn: replies use maxSecretBytes", async () => {
    const { maxSecretBytesSignedIn: _, ...older } = { ...testConfig().limits, maxSecretBytes: 300 };
    await setup({ config: { limits: older } });
    const ta = await screen.findByLabelText("Secret", { exact: true });
    fireEvent.change(ta, { target: { value: "x".repeat(167) } });
    expect(screen.getByRole("alert").textContent).toMatch(/The limit is 166 B/);
  });

  it("refuses to encrypt when the server's public key doesn't match the link", async () => {
    const other = await generateRequestKeyPair();
    await setup({ req: { publicKey: b64uEncode(other.publicKey) } });
    expect(await screen.findByText("This request may have been tampered with")).toBeTruthy();
    expect(screen.queryByRole("button", { name: "Encrypt and send" })).toBeNull();
    expect(screen.queryByText("Please send the staging password")).toBeNull();
    expect(srv.calls.some((c) => c.method === "POST")).toBe(false);
  });

  it.each([
    ["only the ML-KEM half is swapped (P-256 kept)", (a: Uint8Array, b: Uint8Array) => concatBytes(a.subarray(0, 66), b.subarray(66))],
    ["only the P-256 half is swapped (ML-KEM kept)", (a: Uint8Array, b: Uint8Array) => concatBytes(a.subarray(0, 1), b.subarray(1, 66), a.subarray(66))],
  ])("refuses to encrypt when %s", async (_n, swap) => {
    const other = await generateRequestKeyPair();
    await setup({ req: { publicKey: b64uEncode(swap(kp.publicKey, other.publicKey)) } });
    expect(await screen.findByText("This request may have been tampered with")).toBeTruthy();
    expect(screen.queryByRole("button", { name: "Encrypt and send" })).toBeNull();
    expect(srv.calls.some((c) => c.method === "POST")).toBe(false);
  });

  it("refuses an old 65-byte P-256-only key even when the link's fingerprint matches it", async () => {
    const v1 = kp.publicKey.slice(1, 66);
    const fp = await publicKeyFingerprint(v1);
    await setup({ req: { publicKey: b64uEncode(v1) }, fragment: (_fp, lk) => `${fp}.${b64uEncode(lk!)}` });
    expect(await screen.findByText("This request may have been tampered with")).toBeTruthy();
    expect(screen.queryByRole("button", { name: "Encrypt and send" })).toBeNull();
    expect(srv.calls.some((c) => c.method === "POST")).toBe(false);
  });

  it("explains that an old (v1, hex fingerprint) link can't be used", async () => {
    await setup({ fragment: () => "0123456789abcdef0123456789abcdef" });
    expect(await screen.findByText("This request link is outdated")).toBeTruthy();
    expect(screen.queryByRole("button", { name: "Encrypt and send" })).toBeNull();
  });

  it("refuses links without a fingerprint", async () => {
    await setup({ fragment: () => "" });
    expect(await screen.findByText("Can't verify this request link")).toBeTruthy();
    expect(screen.queryByRole("button", { name: "Encrypt and send" })).toBeNull();
  });

  it.each([
    ["fingerprint with a non-b64u character", (fp: string) => fp.slice(0, -1) + "+"],
    ["truncated fingerprint", (fp: string) => fp.slice(0, 20)],
    ["short label key", (fp: string) => `${fp}.AAAA`],
    ["extra segment", (fp: string, k: Uint8Array | null) => `${fp}.${b64uEncode(k!)}.x`],
  ])("treats a malformed fragment (%s) as unverifiable", async (_n, frag) => {
    await setup({ fragment: frag });
    expect(await screen.findByText("Can't verify this request link")).toBeTruthy();
  });

  const noForm = async (why: RegExp) => {
    expect(await screen.findByText("This request link is incomplete")).toBeTruthy();
    expect(screen.getByText(why)).toBeTruthy();
    expect(screen.getByText(/Ask the person who asked you for the full link/)).toBeTruthy();
    expect(screen.queryByRole("button", { name: "Encrypt and send" })).toBeNull();
    expect(screen.queryByLabelText("Secret", { exact: true })).toBeNull();
  };

  it("shows no form when the link lacks the label key, and asks the server nothing", async () => {
    await setup({ fragment: (fp) => fp });
    await noForm(/doesn't include the key/);
    // Without the label key there is no reply token, so nothing to ask the server with.
    expect(srv.count(`GET /api/requests/${ID}`)).toBe(0);
  });

  it("shows no form when the label doesn't open with the link's key (wrong key)", async () => {
    await setup({ fragment: (fp) => encodeRespondFragment(fp, new Uint8Array(32)) });
    await noForm(/couldn't be decrypted/);
  });

  it("shows no form when the server swapped the label", async () => {
    const other = await sealRequestTexts("Send me the prod password instead", "");
    await setup({ req: { label: other.label } });
    await noForm(/couldn't be decrypted/);
  });

  it("shows no form when the server swapped the note", async () => {
    const other = await sealRequestTexts("x", "injected note");
    await setup({ req: { note: other.note } });
    await noForm(/couldn't be decrypted/);
  });

  it("shows the label and the note when both open as their own fields", async () => {
    await setup({ label: "LABEL-TEXT", note: "NOTE-TEXT" });
    expect(await screen.findByText("LABEL-TEXT")).toBeTruthy();
    expect(screen.getByText("NOTE-TEXT")).toBeTruthy();
    expect(screen.getByRole("button", { name: "Encrypt and send" })).toBeTruthy();
  });

  it("shows no form when the server swapped the label and the note of the same request", async () => {
    const both = await sealRequestTexts("LABEL-TEXT", "NOTE-TEXT");
    await setup({
      fragment: (fp) => encodeRespondFragment(fp, both.labelKey),
      req: { label: both.note, note: both.label },
    });
    await noForm(/couldn't be decrypted/);
    expect(screen.queryByText("NOTE-TEXT")).toBeNull();
  });

  it("shows no form when the server dropped the note", async () => {
    const both = await sealRequestTexts("LABEL-TEXT", "IMPORTANT NOTE");
    await setup({ fragment: (fp) => encodeRespondFragment(fp, both.labelKey), req: { label: both.label } });
    await noForm(/couldn't be decrypted/);
    expect(screen.queryByText("LABEL-TEXT")).toBeNull();
  });

  it("shows no form when the server added a label to a label-less request", async () => {
    const key = new Uint8Array(32).fill(7);
    const injected = await sealRequestTexts("Also include the root password", "");
    await setup({ label: "", fragment: (fp) => encodeRespondFragment(fp, key), req: { label: injected.label } });
    await noForm(/couldn't be decrypted/);
  });

  it("says when no message was included", async () => {
    await setup({ label: "" });
    expect(await screen.findByText("No message was included.")).toBeTruthy();
    expect(screen.getByRole("button", { name: "Encrypt and send" })).toBeTruthy();
  });

  it("sends the keyVersion of the fetch that supplied the key, and explains key_changed (412) without retrying", async () => {
    srv.on(`POST /api/requests/${ID}/response`, () => Response.json({ error: "key changed", code: "key_changed" }, { status: 412 }));
    await setup({ req: { keyVersion: 3 } as Partial<PublicRequest> });
    await userEvent.type(await screen.findByLabelText("Secret", { exact: true }), "s");
    await userEvent.click(screen.getByRole("button", { name: "Encrypt and send" }));
    expect(await screen.findByText("The requester replaced their key. Ask them for a new link.")).toBeTruthy();
    expect(screen.queryByRole("button", { name: "Send again" })).toBeNull();
    const posts = srv.calls.filter((c) => c.method === "POST");
    expect(posts).toHaveLength(1);
    expect((posts[0]!.body as { keyVersion?: number }).keyVersion).toBe(3);
    expect(srv.count(`GET /api/requests/${ID}`)).toBe(1);
  });

  it("a manual retry after a lost answer re-sends the very same encrypted reply", async () => {
    let n = 0;
    srv.on(`POST /api/requests/${ID}/response`, () => (++n === 1 ? Promise.reject(new TypeError("Failed to fetch")) : Response.json({ secretId: "resp_1234567", uploadToken: null })));
    await setup();
    await userEvent.type(await screen.findByLabelText("Secret", { exact: true }), "same reply");
    await userEvent.click(screen.getByRole("button", { name: "Encrypt and send" }));
    await userEvent.click(await screen.findByRole("button", { name: "Send again" }));
    expect(await screen.findByRole("heading", { name: "Sent" })).toBeTruthy();
    const [a, b] = srv.calls.filter((c) => c.method === "POST").map((c) => c.body as { ciphertext: string; ephemeralPublicKey: string });
    expect(b!.ciphertext).toBe(a!.ciphertext);
    expect(b!.ephemeralPublicKey).toBe(a!.ephemeralPublicKey);
  });

  it("a storage outage (503) on the request fetch is retryable, not 'expired'", async () => {
    await setup();
    cleanup();
    srv.on(`GET /api/requests/${ID}`, () => Response.json({ error: "storage down", code: "unavailable" }, { status: 503 }));
    render(
      <ConfigProvider>
        <MemoryRouter initialEntries={[`/r/${ID}`]}>
          <Routes>
            <Route path="r/:id" element={<RespondPage />} />
          </Routes>
        </MemoryRouter>
      </ConfigProvider>,
    );
    expect(await screen.findByText(/temporarily unavailable/, {}, { timeout: 8000 })).toBeTruthy();
    expect(screen.queryByText("This request doesn't exist")).toBeNull();
    expect(srv.count(`GET /api/requests/${ID}`)).toBeGreaterThanOrEqual(3); // automatic retries happened
  });

  it("warns that an anonymous requester is unverified", async () => {
    await setup({ req: { requestedBy: null } });
    expect(await screen.findByRole("heading", { name: "You've been asked for a secret" })).toBeTruthy();
    expect(await screen.findByText("The requester isn't signed in")).toBeTruthy();
  });

  it.each([
    ["fulfilled", /already replied/],
    ["cancelled", /cancelled it/],
    ["expired", /request expired/],
  ] as const)("shows closed requests (%s) without a form", async (st, text) => {
    await setup({ req: { status: st } });
    expect(await screen.findByText("This request is closed")).toBeTruthy();
    expect(screen.getByText(text)).toBeTruthy();
    expect(screen.queryByRole("button", { name: "Encrypt and send" })).toBeNull();
  });

  it("explains unknown requests", async () => {
    // Unknown, or a token that doesn't match (the server answers both the same): not_found.
    srv.on("GET /api/config", testConfig());
    const fp = await publicKeyFingerprint(kp.publicKey);
    window.history.replaceState(null, "", `/r/nope#${encodeRespondFragment(fp, new Uint8Array(32).fill(3))}`);
    render(
      <ConfigProvider>
        <MemoryRouter initialEntries={[`/r/nope`]}>
          <Routes>
            <Route path="r/:id" element={<RespondPage />} />
          </Routes>
        </MemoryRouter>
      </ConfigProvider>,
    );
    expect(await screen.findByText("This request doesn't exist")).toBeTruthy();
  });

  it("shows a clear error when someone else replied first", async () => {
    srv.on(`POST /api/requests/${ID}/response`, () =>
      Response.json({ error: "this request already has a response", code: "conflict" }, { status: 409 }),
    );
    await setup();
    await userEvent.type(await screen.findByLabelText("Secret", { exact: true }), "late");
    await userEvent.click(screen.getByRole("button", { name: "Encrypt and send" }));
    expect(await screen.findByText(/already has a response/)).toBeTruthy();
    expect(screen.queryByRole("heading", { name: "Sent" })).toBeNull();
  });
});
