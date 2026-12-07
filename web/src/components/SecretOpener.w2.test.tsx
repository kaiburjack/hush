// @vitest-environment jsdom
/**
 * W2 (policy.prefetchSecret = false: no status lookup, open directly) and the W1 failure states
 * of the opener (timeouts, outcome_unknown, rate limits, cancelling a download).
 */
import { cleanup, render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter } from "../lib/router";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type { AppConfig } from "../api";
import { DEFAULT_POLICY } from "../api";
import { ConfigProvider } from "../config";
import { b64uEncode, type Bytes } from "../crypto/encoding";
import { generateLinkKey, sealEnvelope } from "../crypto/envelope";
import { sealSecret } from "../lib/secrets";
import { fakeServer, testConfig, type FakeServer } from "../test/server";
import { SecretOpener } from "./SecretOpener";

const ID = "sec_ABCDEFGH";
let srv: FakeServer;

async function textSecret(text: string, key: Bytes, password?: string, oneTime = true) {
  const { envelope } = await sealEnvelope({ v: 1, type: "text", text }, key, password);
  return { ciphertext: b64uEncode(envelope), oneTime, hasFile: false, fileSize: 0, passwordProtected: !!password, downloadUrl: null, downloadToken: null };
}

const blindTop = { prefetchSecret: false } as Partial<AppConfig>;
const blindPolicy = { policy: { ...DEFAULT_POLICY, prefetchSecret: false } } as Partial<AppConfig>;

function mount(linkKey: Bytes | null, cfg: Partial<AppConfig> = blindTop, onOpened?: () => void) {
  srv.on("GET /api/config", { ...testConfig(), ...cfg });
  return render(
    <ConfigProvider>
      <MemoryRouter initialEntries={[`/s/${ID}`]}>
        <SecretOpener secretId={ID} linkKey={linkKey} onOpened={onOpened} />
      </MemoryRouter>
    </ConfigProvider>,
  );
}

const apiErr = (status: number, code: string, headers: Record<string, string> = {}) => () =>
  Response.json({ error: "raw server English", code }, { status, headers });

beforeEach(() => {
  srv = fakeServer();
  vi.stubGlobal("URL", Object.assign(URL, { createObjectURL: vi.fn(() => "blob:x"), revokeObjectURL: vi.fn() }));
});
afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

describe("prefetchSecret off (W2)", () => {
  it.each([
    ["at the top level", blindTop],
    ["under policy", blindPolicy],
  ])("skips the status lookup when the flag is %s, warns generically and opens on Reveal", async (_, cfg) => {
    const key = generateLinkKey();
    srv.on(`POST /api/secrets/${ID}/open`, await textSecret("blind text", key));
    const opened = vi.fn();
    mount(key, cfg, opened);
    expect(await screen.findByText(/may only be viewable once/)).toBeTruthy();
    expect(screen.queryByText("Expires")).toBeNull(); // nothing is known yet
    expect(srv.count(`GET /api/secrets/${ID}`)).toBe(0);
    expect(srv.count(`POST /api/secrets/${ID}/open`)).toBe(0);
    await userEvent.click(screen.getByRole("button", { name: "Reveal secret" }));
    expect((await screen.findByLabelText("Secret content")).textContent).toBe("blind text");
    expect(srv.count(`POST /api/secrets/${ID}/open`)).toBe(1);
    expect(srv.count(`GET /api/secrets/${ID}`)).toBe(0);
    expect(opened).toHaveBeenCalledTimes(1);
  });

  it("offers an optional password field from the start; a missing or wrong one can be re-entered without refetching", async () => {
    const key = generateLinkKey();
    srv.on(`POST /api/secrets/${ID}/open`, await textSecret("pw protected", key, "right"));
    mount(key);
    const button = await screen.findByRole("button", { name: "Reveal secret" });
    // Nothing is known before fetching: the field is there (optional), so its answer moves nothing.
    const pw = screen.getByLabelText("Password", { exact: true });
    expect(screen.getByText(/Only needed if the sender protected/)).toBeTruthy();
    expect(document.activeElement).not.toBe(pw);
    const held = () => screen.getByText(/held only in this tab/).closest(".swap-layer")!.classList.contains("is-off");
    expect(held()).toBe(true); // laid out (hidden) from the start, in one cell with the warning
    await userEvent.click(button);
    expect(await screen.findByRole("alert")).toHaveProperty("textContent", "This secret is protected with a password. Enter it and try again.");
    expect(held()).toBe(false);
    // The same button (never a new element in its place), now asking to try again.
    expect(screen.getByRole("button", { name: "Try again" })).toBe(button);
    await userEvent.type(pw, "wrong");
    await userEvent.click(screen.getByRole("button", { name: "Try again" }));
    expect(await screen.findByText(/password isn't right/)).toBeTruthy();
    await userEvent.clear(pw);
    await userEvent.type(pw, "right");
    await userEvent.click(screen.getByRole("button", { name: "Try again" }));
    expect((await screen.findByLabelText("Secret content")).textContent).toBe("pw protected");
    expect(srv.count(`POST /api/secrets/${ID}/open`)).toBe(1);
  });

  it("asks for a separately sent key, then opens", async () => {
    const key = generateLinkKey();
    srv.on(`POST /api/secrets/${ID}/open`, await textSecret("sep", key));
    mount(null);
    const input = await screen.findByLabelText("Decryption key");
    await userEvent.click(input);
    await userEvent.paste(b64uEncode(key));
    await userEvent.click(screen.getByRole("button", { name: "Reveal secret" }));
    expect((await screen.findByLabelText("Secret content")).textContent).toBe("sep");
  });

  it.each([
    ["not_found", 404, /isn't available/],
    ["not_ready", 409, /still uploading/],
    ["not_recipient", 403, /for someone else/],
    ["restricted", 403, /for someone else/],
    ["recipient_required", 401, /for a specific person/],
  ])("maps %s on open to the same screens as with a status lookup", async (code, httpStatus, heading) => {
    srv.on(`POST /api/secrets/${ID}/open`, apiErr(httpStatus, code));
    mount(generateLinkKey(), { ...blindTop, auth: { enabled: true, loginUrl: "/auth/login", logoutUrl: "/auth/logout", requireForCreate: false }, user: code.includes("recipient") && code !== "recipient_required" ? { email: "x@example.com" } : null });
    await userEvent.click(await screen.findByRole("button", { name: "Reveal secret" }));
    expect(await screen.findByRole("heading", { name: heading })).toBeTruthy();
    expect(screen.queryByText(/raw server English/)).toBeNull();
  });

  it("maps unauthorized on open to the sign-in gate", async () => {
    srv.on(`POST /api/secrets/${ID}/open`, apiErr(401, "unauthorized"));
    mount(generateLinkKey(), { ...blindTop, auth: { enabled: true, loginUrl: "/auth/login", logoutUrl: "/auth/logout", requireForCreate: false } });
    await userEvent.click(await screen.findByRole("button", { name: "Reveal secret" }));
    expect(await screen.findByRole("heading", { name: "Sign in to open this secret" })).toBeTruthy();
  });

  it("'Check again' after not_ready goes back to Reveal without opening anything", async () => {
    srv.on(`POST /api/secrets/${ID}/open`, apiErr(409, "not_ready"));
    mount(generateLinkKey());
    await userEvent.click(await screen.findByRole("button", { name: "Reveal secret" }));
    await userEvent.click(await screen.findByRole("button", { name: "Check again" }));
    expect(await screen.findByRole("button", { name: "Reveal secret" })).toBeTruthy();
    expect(srv.count(`POST /api/secrets/${ID}/open`)).toBe(1);
    expect(srv.count(`GET /api/secrets/${ID}`)).toBe(0);
  });

  it("downloads files (password after fetching)", async () => {
    const key = generateLinkKey();
    const bytes = new Uint8Array(5000).map((_, i) => i % 251);
    const sealed = await sealSecret({ kind: "file", file: new File([bytes], "report.bin", { type: "application/octet-stream" }) }, key, "pw");
    srv.on(`POST /api/secrets/${ID}/open`, {
      ciphertext: sealed.ciphertext,
      oneTime: true,
      hasFile: true,
      fileSize: sealed.fileSize,
      passwordProtected: true,
      downloadUrl: `/api/secrets/${ID}/file`,
      downloadToken: "tok",
    });
    const encrypted = new Uint8Array(await sealed.file!.arrayBuffer()); // jsdom Blobs aren't fetch bodies
    srv.on(`GET /api/secrets/${ID}/file`, () => new Response(encrypted));
    mount(key);
    await userEvent.click(await screen.findByRole("button", { name: "Reveal secret" }));
    await userEvent.type(await screen.findByLabelText("Password", { exact: true }), "pw");
    await userEvent.click(screen.getByRole("button", { name: "Try again" }));
    expect(await screen.findByRole("heading", { name: "Your file is ready" })).toBeTruthy();
    expect(screen.getByText("report.bin")).toBeTruthy();
    expect(srv.count(`POST /api/secrets/${ID}/open`)).toBe(1);
    expect(srv.calls.find((c) => c.url.endsWith("/file"))!.headers.get("X-Download-Token")).toBe("tok");
  });
});

describe("opener failure states (W1)", () => {
  const ready = () => Response.json({ id: ID, oneTime: true, hasFile: false, fileSize: 0, passwordProtected: false, expiresAt: new Date(Date.now() + 3600e3).toISOString(), ready: true });

  it("outcome_unknown: explains that it may have been opened, never retries, offers no retry", async () => {
    srv.on(`GET /api/secrets/${ID}`, ready);
    srv.on(`POST /api/secrets/${ID}/open`, apiErr(503, "outcome_unknown"));
    mount(generateLinkKey(), {});
    await userEvent.click(await screen.findByRole("button", { name: "Reveal secret" }));
    expect(await screen.findByText("The secret may have been opened. If the link no longer works, ask the sender for a new one.")).toBeTruthy();
    expect(screen.queryByRole("button", { name: "Try again" })).toBeNull();
    expect(srv.count(`POST /api/secrets/${ID}/open`)).toBe(1);
  });

  it("a draining server (503) on open: friendly message and a manual retry back to Reveal", async () => {
    srv.on(`GET /api/secrets/${ID}`, ready);
    srv.on(`POST /api/secrets/${ID}/open`, apiErr(503, "unavailable"));
    mount(generateLinkKey(), {});
    await userEvent.click(await screen.findByRole("button", { name: "Reveal secret" }));
    expect(await screen.findByText(/temporarily unavailable/)).toBeTruthy();
    expect(srv.count(`POST /api/secrets/${ID}/open`)).toBe(1);
    await userEvent.click(screen.getByRole("button", { name: "Try again" }));
    expect(await screen.findByRole("button", { name: "Reveal secret" })).toBeTruthy();
    expect(srv.count(`POST /api/secrets/${ID}/open`)).toBe(1); // the user decides to open again
  });

  it("a 429 on open shows the wait from Retry-After", async () => {
    srv.on(`GET /api/secrets/${ID}`, ready);
    srv.on(`POST /api/secrets/${ID}/open`, apiErr(429, "rate_limited", { "Retry-After": "12" }));
    mount(generateLinkKey(), {});
    await userEvent.click(await screen.findByRole("button", { name: "Reveal secret" }));
    expect(await screen.findByText(/Too many requests\. Try again in 12 s\./)).toBeTruthy();
  });

  it("a failed status lookup (after automatic retries) shows a retry button", async () => {
    let n = 0;
    srv.on(`GET /api/secrets/${ID}`, () => (++n <= 3 ? apiErr(503, "unavailable")() : ready()));
    mount(generateLinkKey(), {});
    expect(await screen.findByText(/temporarily unavailable/, {}, { timeout: 10_000 })).toBeTruthy();
    expect(n).toBe(3); // 1 + 2 automatic retries
    await userEvent.click(screen.getByRole("button", { name: "Try again" }));
    expect(await screen.findByRole("button", { name: "Reveal secret" })).toBeTruthy();
  });

  it("the download can be cancelled; a one-time file that already sent bytes is not offered again", async () => {
    const key = generateLinkKey();
    const sealed = await sealSecret({ kind: "file", file: new File([new Uint8Array(3 << 20)], "big.bin") }, key, undefined);
    srv.on(`GET /api/secrets/${ID}`, () =>
      Response.json({ id: ID, oneTime: true, hasFile: true, fileSize: sealed.fileSize, passwordProtected: false, expiresAt: new Date(Date.now() + 3600e3).toISOString(), ready: true }),
    );
    srv.on(`POST /api/secrets/${ID}/open`, {
      ciphertext: sealed.ciphertext,
      oneTime: true,
      hasFile: true,
      fileSize: sealed.fileSize,
      passwordProtected: false,
      downloadUrl: `/api/secrets/${ID}/file`,
      downloadToken: "tok",
    });
    // Sends the first MiB, then nothing more until cancelled.
    srv.on(`GET /api/secrets/${ID}/file`, async () => {
      const head = new Uint8Array(await sealed.file!.slice(0, 1 << 20).arrayBuffer());
      return new Response(new ReadableStream({ start: (c) => c.enqueue(head) }));
    });
    mount(key, {});
    await userEvent.click(await screen.findByRole("button", { name: "Reveal and download" }));
    const cancel = await screen.findByRole("button", { name: "Cancel" });
    await screen.findByText(/1\.0 MB of/);
    await userEvent.click(cancel);
    expect(await screen.findByRole("heading", { name: "The download didn't finish" })).toBeTruthy();
    expect(screen.getByText(/Cancelled\..*one-time file/)).toBeTruthy();
    expect(screen.queryByRole("button", { name: "Retry download" })).toBeNull();
  });
});
