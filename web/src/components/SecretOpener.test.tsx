// @vitest-environment jsdom
import { cleanup, render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter } from "react-router";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type { AppConfig, SecretStatus } from "../api";
import { ConfigProvider } from "../config";
import { b64uEncode, type Bytes } from "../crypto/encoding";
import { generateLinkKey, sealEnvelope } from "../crypto/envelope";
import { fakeServer, testConfig, type FakeServer } from "../test/server";
import { SecretOpener } from "./SecretOpener";

const ID = "sec_ABCDEFGH";
let srv: FakeServer;

function status(over: Partial<SecretStatus> = {}): SecretStatus {
  return { id: ID, oneTime: true, hasFile: false, fileSize: 0, passwordProtected: false, expiresAt: new Date(Date.now() + 3600e3).toISOString(), ready: true, ...over };
}

async function textSecret(text: string, key: Bytes, password?: string) {
  const { envelope } = await sealEnvelope({ v: 1, type: "text", text }, key, password);
  return { ciphertext: b64uEncode(envelope), oneTime: true, hasFile: false, fileSize: 0, passwordProtected: !!password, downloadUrl: null, downloadToken: null };
}

function mount(linkKey: Bytes | null, onOpened?: () => void, cfg: Partial<AppConfig> = {}) {
  srv.on("GET /api/config", testConfig(cfg));
  return render(
    <ConfigProvider>
      <MemoryRouter initialEntries={[`/s/${ID}`]}>
        <SecretOpener secretId={ID} linkKey={linkKey} onOpened={onOpened} />
      </MemoryRouter>
    </ConfigProvider>,
  );
}

beforeEach(() => {
  srv = fakeServer();
});
afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

describe("SecretOpener", () => {
  it("shows 'not available' for an unknown or already-burned secret", async () => {
    mount(generateLinkKey());
    expect(await screen.findByRole("heading", { name: /isn't available/ })).toBeTruthy();
    expect(srv.count(`POST /api/secrets/${ID}/open`)).toBe(0);
  });

  it("shows a retryable error when the status lookup fails", async () => {
    srv.on(`GET /api/secrets/${ID}`, () => Response.json({ error: "db down", code: "internal" }, { status: 500 }));
    mount(generateLinkKey());
    expect(await screen.findByText(/Something went wrong on the server/)).toBeTruthy();
    srv.on(`GET /api/secrets/${ID}`, status());
    await userEvent.click(screen.getByRole("button", { name: "Try again" }));
    expect(await screen.findByRole("button", { name: "Reveal secret" })).toBeTruthy();
  });

  it("waits for an unfinished upload and re-checks on demand", async () => {
    srv.on(`GET /api/secrets/${ID}`, status({ hasFile: true, fileSize: 100, ready: false }));
    mount(generateLinkKey());
    expect(await screen.findByRole("heading", { name: /still uploading/ })).toBeTruthy();
    srv.on(`GET /api/secrets/${ID}`, status({ hasFile: true, fileSize: 2048 }));
    await userEvent.click(screen.getByRole("button", { name: "Check again" }));
    expect(await screen.findByRole("button", { name: "Reveal and download" })).toBeTruthy();
    expect(screen.getByText("2.0 KB")).toBeTruthy();
  });

  it("does not open (burn) anything until the recipient clicks Reveal", async () => {
    const key = generateLinkKey();
    srv.on(`GET /api/secrets/${ID}`, status());
    srv.on(`POST /api/secrets/${ID}/open`, await textSecret("s3cr3t", key));
    const opened = vi.fn();
    mount(key, opened);
    await screen.findByRole("button", { name: "Reveal secret" });
    expect(screen.getByText(/You can open this only once/)).toBeTruthy();
    expect(srv.count(`POST /api/secrets/${ID}/open`)).toBe(0);
    expect(opened).not.toHaveBeenCalled();

    await userEvent.click(screen.getByRole("button", { name: "Reveal secret" }));
    expect((await screen.findByLabelText("Secret content")).textContent).toBe("s3cr3t");
    expect(srv.count(`POST /api/secrets/${ID}/open`)).toBe(1);
    expect(opened).toHaveBeenCalledTimes(1);
  });

  it("hide/show masks the secret and reflects it in aria-pressed", async () => {
    const key = generateLinkKey();
    srv.on(`GET /api/secrets/${ID}`, status({ oneTime: false }));
    srv.on(`POST /api/secrets/${ID}/open`, await textSecret("visible", key));
    mount(key);
    await userEvent.click(await screen.findByRole("button", { name: "Reveal secret" }));
    const pre = await screen.findByLabelText("Secret content");
    const hide = screen.getByRole("button", { name: "Hide" });
    expect(hide.getAttribute("aria-pressed")).toBe("false");
    await userEvent.click(hide);
    expect(pre.className).toContain("is-masked");
    expect(screen.getByRole("button", { name: "Show" }).getAttribute("aria-pressed")).toBe("true");
  });

  it("retries a wrong password locally without fetching the one-time secret again", async () => {
    const key = generateLinkKey();
    srv.on(`GET /api/secrets/${ID}`, status({ passwordProtected: true }));
    srv.on(`POST /api/secrets/${ID}/open`, await textSecret("behind a password", key, "right"));
    mount(key);
    const reveal = await screen.findByRole("button", { name: "Reveal secret" });
    expect((reveal as HTMLButtonElement).disabled).toBe(true); // password still empty
    const pw = screen.getByLabelText("Password", { exact: true });
    await userEvent.type(pw, "wrong");
    await userEvent.click(reveal);
    expect((await screen.findByRole("alert")).textContent).toMatch(/password isn't right/);
    expect(screen.getByText(/held only in this tab/)).toBeTruthy();

    await userEvent.clear(pw);
    await userEvent.type(pw, "right");
    await userEvent.click(screen.getByRole("button", { name: "Try again" }));
    expect((await screen.findByLabelText("Secret content")).textContent).toBe("behind a password");
    expect(srv.count(`POST /api/secrets/${ID}/open`)).toBe(1);
  });

  it("asks for the key when the link has none, validating what is pasted", async () => {
    const key = generateLinkKey();
    srv.on(`GET /api/secrets/${ID}`, status());
    srv.on(`POST /api/secrets/${ID}/open`, await textSecret("separate", key));
    mount(null);
    const input = await screen.findByLabelText("Decryption key");
    const reveal = screen.getByRole("button", { name: "Reveal secret" }) as HTMLButtonElement;
    expect(reveal.disabled).toBe(true);
    await userEvent.type(input, "too-short");
    expect(screen.getByText(/doesn't look like a complete key/)).toBeTruthy();
    expect(input.getAttribute("aria-invalid")).toBe("true");
    expect(reveal.disabled).toBe(true);
    // Pasting the whole link works too: the key is taken from after '#'.
    await userEvent.clear(input);
    await userEvent.click(input);
    await userEvent.paste(`https://hush.example/s/${ID}#${b64uEncode(key)}`);
    expect(reveal.disabled).toBe(false);
    await userEvent.click(reveal);
    expect((await screen.findByLabelText("Secret content")).textContent).toBe("separate");
  });

  it("explains a wrong key and lets the recipient fix it without refetching", async () => {
    const key = generateLinkKey();
    srv.on(`GET /api/secrets/${ID}`, status());
    srv.on(`POST /api/secrets/${ID}/open`, await textSecret("x", key));
    mount(null);
    const input = await screen.findByLabelText("Decryption key");
    await userEvent.click(input);
    await userEvent.paste(b64uEncode(generateLinkKey()));
    await userEvent.click(screen.getByRole("button", { name: "Reveal secret" }));
    expect((await screen.findByRole("alert")).textContent).toMatch(/doesn't match this secret/);
    await userEvent.clear(input);
    await userEvent.click(input);
    await userEvent.paste(b64uEncode(key));
    await userEvent.click(screen.getByRole("button", { name: "Try again" }));
    expect((await screen.findByLabelText("Secret content")).textContent).toBe("x");
    expect(srv.count(`POST /api/secrets/${ID}/open`)).toBe(1);
  });

  it("treats a secret burned between status and open as gone", async () => {
    srv.on(`GET /api/secrets/${ID}`, status());
    srv.on(`POST /api/secrets/${ID}/open`, () => Response.json({ error: "gone", code: "not_found" }, { status: 404 }));
    const opened = vi.fn();
    mount(generateLinkKey(), opened);
    await userEvent.click(await screen.findByRole("button", { name: "Reveal secret" }));
    expect(await screen.findByRole("heading", { name: /isn't available/ })).toBeTruthy();
    expect(opened).not.toHaveBeenCalled();
  });

  it("reports a damaged envelope distinctly", async () => {
    const key = generateLinkKey();
    srv.on(`GET /api/secrets/${ID}`, status());
    srv.on(`POST /api/secrets/${ID}/open`, { ...(await textSecret("x", key)), ciphertext: b64uEncode(new Uint8Array([9, 0, 1, 2])) });
    mount(key);
    await userEvent.click(await screen.findByRole("button", { name: "Reveal secret" }));
    expect((await screen.findByRole("alert")).textContent).toMatch(/newer version/);
  });

  it("shows the multi-view wording and no one-time warning for multi-view secrets", async () => {
    srv.on(`GET /api/secrets/${ID}`, status({ oneTime: false }));
    mount(generateLinkKey());
    await screen.findByRole("button", { name: "Reveal secret" });
    expect(screen.getByText("Until it expires")).toBeTruthy();
    expect(screen.queryByText(/only once/)).toBeNull();
  });

  it("uses the subject wording it is given", async () => {
    srv.on(`GET /api/secrets/${ID}`, status());
    srv.on("GET /api/config", testConfig());
    render(
      <ConfigProvider>
        <MemoryRouter>
          <SecretOpener secretId={ID} linkKey={generateLinkKey()} subject="reply" />
        </MemoryRouter>
      </ConfigProvider>,
    );
    expect(await screen.findByRole("button", { name: "Reveal reply" })).toBeTruthy();
  });
});
