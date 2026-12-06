// @vitest-environment jsdom
import { cleanup, render, screen } from "@testing-library/react";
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
  recoverResponseKey,
  sealLabel,
  type RequestKeyPair,
} from "../crypto/request";
import { fakeServer, testConfig, type FakeServer } from "../test/server";
import { RespondPage } from "./RespondPage";

const ID = "req_ABCDEFGH";
let srv: FakeServer;
let kp: RequestKeyPair;

async function setup(
  opts: { label?: string; fragment?: (fp: string, labelKey: Uint8Array | null) => string; req?: Partial<PublicRequest>; config?: Partial<AppConfig> } = {},
) {
  const { ciphertext, labelKey } = await sealLabel(opts.label ?? "Please send the staging password");
  const fp = await publicKeyFingerprint(kp.publicKey);
  const frag = opts.fragment ? opts.fragment(fp, labelKey) : encodeRespondFragment(fp, labelKey);
  srv.on("GET /api/config", testConfig(opts.config));
  srv.on(`GET /api/requests/${ID}`, {
    id: ID,
    label: ciphertext,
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
    await setup();
    expect(await screen.findByRole("heading", { name: "alice@example.com is asking for a secret" })).toBeTruthy();
    expect(await screen.findByText("Please send the staging password")).toBeTruthy();
    expect(screen.queryByText(/isn't signed in/)).toBeNull();
    // Fragment is stripped from the address bar.
    expect(window.location.hash).toBe("");

    await userEvent.type(screen.getByLabelText("Secret", { exact: true }), "hunter2");
    await userEvent.click(screen.getByRole("button", { name: "Encrypt and send" }));
    expect(await screen.findByRole("heading", { name: "Sent" })).toBeTruthy();

    const post = srv.calls.find((c) => c.method === "POST")!;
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
    expect(payload).toEqual({ v: 1, type: "text", text: "hunter2" });
  });

  it("replies get the signed-in text limit even when the responder is signed out", async () => {
    srv.on(`POST /api/requests/${ID}/response`, { secretId: "resp_1234567", uploadToken: null });
    const limits = { ...testConfig().limits, maxSecretBytes: 300, maxSecretBytesSignedIn: 1000 };
    await setup({ config: { limits, auth: { ...testConfig().auth, enabled: true } } });
    const ta = await screen.findByLabelText("Secret", { exact: true });
    // Over the anonymous create limit (300), well under the reply limit (1000).
    fireEvent.change(ta, { target: { value: "x".repeat(500) } });
    expect(screen.queryByRole("alert")).toBeNull();
    expect(ta.getAttribute("aria-invalid")).toBe("false");
    // Over the reply limit: refused, with no sign-in hint (signing in wouldn't help).
    fireEvent.change(ta, { target: { value: "x".repeat(745) } });
    expect(screen.getByRole("alert").textContent).toMatch(/The limit is 744 B; share it as a file instead\.$/);
    await userEvent.click(screen.getByRole("button", { name: "Encrypt and send" }));
    expect(srv.count(`POST /api/requests/${ID}/response`)).toBe(0);
  });

  it("an older server without maxSecretBytesSignedIn: replies use maxSecretBytes", async () => {
    const { maxSecretBytesSignedIn: _, ...older } = { ...testConfig().limits, maxSecretBytes: 300 };
    await setup({ config: { limits: older } });
    const ta = await screen.findByLabelText("Secret", { exact: true });
    fireEvent.change(ta, { target: { value: "x".repeat(45) } });
    expect(screen.getByRole("alert").textContent).toMatch(/The limit is 44 B/);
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
    await setup({ req: { publicKey: b64uEncode(v1) }, fragment: () => fp });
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

  it("shows no form when the link lacks the label key", async () => {
    await setup({ fragment: (fp) => fp });
    await noForm(/doesn't include the key/);
  });

  it("shows no form when the label doesn't open with the link's key (wrong key)", async () => {
    await setup({ fragment: (fp) => encodeRespondFragment(fp, new Uint8Array(32)) });
    await noForm(/couldn't be decrypted/);
  });

  it("shows no form when the server swapped the label", async () => {
    const other = await sealLabel("Send me the prod password instead");
    await setup({ req: { label: other.ciphertext } });
    await noForm(/couldn't be decrypted/);
  });

  it("shows no form when the server swapped the note", async () => {
    const other = await sealLabel("injected note");
    await setup({ req: { note: other.ciphertext } });
    await noForm(/couldn't be decrypted/);
  });

  it("shows no form when the server added a label to a label-less request", async () => {
    const key = new Uint8Array(32).fill(7);
    const injected = await sealLabel("Also include the root password");
    await setup({ label: "", fragment: (fp) => encodeRespondFragment(fp, key), req: { label: injected.ciphertext } });
    await noForm(/couldn't be decrypted/);
  });

  it("says when no message was included", async () => {
    await setup({ label: "", fragment: (fp) => encodeRespondFragment(fp, new Uint8Array(32).fill(1)) });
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
    srv.on("GET /api/config", testConfig());
    window.history.replaceState(null, "", `/r/nope#x`);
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
