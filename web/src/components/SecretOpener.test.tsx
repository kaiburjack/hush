// @vitest-environment jsdom
import { cleanup, render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter } from "../lib/router";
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
    // The clicked button is gone: focus moves to the sealed view's heading.
    await waitFor(() => expect(document.activeElement).toBe(screen.getByRole("heading", { name: /waiting/ })));
  });

  it("waits for an unfinished upload and re-checks on demand", async () => {
    srv.on(`GET /api/secrets/${ID}`, status({ hasFile: true, fileSize: 100, ready: false }));
    mount(generateLinkKey());
    expect(await screen.findByRole("heading", { name: /still uploading/ })).toBeTruthy();
    srv.on(`GET /api/secrets/${ID}`, status({ hasFile: true, fileSize: 2048 }));
    await userEvent.click(screen.getByRole("button", { name: "Check again" }));
    expect(await screen.findByRole("button", { name: "Reveal and download" })).toBeTruthy();
    await waitFor(() => expect(document.activeElement?.tagName).toBe("H2"));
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

  it("reserves the error line before a wrong password, and keeps both one-time notices in one cell", async () => {
    const key = generateLinkKey();
    srv.on(`GET /api/secrets/${ID}`, status({ passwordProtected: true }));
    srv.on(`POST /api/secrets/${ID}/open`, await textSecret("x", key, "right"));
    mount(key);
    await screen.findByRole("button", { name: "Reveal secret" });
    // The slot is there before anything failed, sized by the message it may show (drawn by CSS).
    const slot = document.querySelector(".reserved-message")!;
    expect(slot).toBeTruthy();
    expect(slot.querySelector("[data-text]")?.getAttribute("data-text")).toMatch(/password isn't right/);
    expect(screen.queryByRole("alert")).toBeNull();
    expect(screen.queryByText(/password isn't right/)).toBeNull();
    // "Opens only once" and "held in this tab" share a swap slot; only the first is visible now.
    const once = screen.getByText(/open this only once/).closest(".swap-layer")!;
    const held = screen.getByText(/held only in this tab/).closest(".swap-layer")!;
    expect(once.parentElement).toBe(held.parentElement);
    expect(once.classList.contains("is-off")).toBe(false);
    expect(held.classList.contains("is-off")).toBe(true);

    await userEvent.type(screen.getByLabelText("Password", { exact: true }), "wrong");
    await userEvent.click(screen.getByRole("button", { name: "Reveal secret" }));
    const alert = await screen.findByRole("alert");
    expect(alert.parentElement).toBe(slot); // same slot, nothing new inserted above the button
    expect(once.classList.contains("is-off")).toBe(true);
    expect(held.classList.contains("is-off")).toBe(false);
  });

  it("re-announces an identical wrong-password error (a fresh alert element), and refocuses the field", async () => {
    const key = generateLinkKey();
    srv.on(`GET /api/secrets/${ID}`, status({ passwordProtected: true }));
    srv.on(`POST /api/secrets/${ID}/open`, await textSecret("x", key, "right"));
    mount(key);
    const pw = (await screen.findByLabelText("Password", { exact: true })) as HTMLInputElement;
    await userEvent.type(pw, "wrong");
    await userEvent.click(screen.getByRole("button", { name: "Reveal secret" }));
    const first = await screen.findByRole("alert");
    // The button that was clicked was disabled while checking: focus is back in the field, selected.
    await waitFor(() => expect(document.activeElement).toBe(pw));
    expect(pw.selectionStart).toBe(0);
    expect(pw.selectionEnd).toBe(5);
    await userEvent.click(screen.getByRole("button", { name: "Try again" }));
    await waitFor(() => expect(screen.getByRole("alert")).not.toBe(first));
    expect(first.isConnected).toBe(false);
    expect(screen.getByRole("alert").textContent).toBe(first.textContent);
  });

  it("moves focus to the revealed secret's heading (not the secret itself, nor <body>)", async () => {
    const key = generateLinkKey();
    srv.on(`GET /api/secrets/${ID}`, status());
    srv.on(`POST /api/secrets/${ID}/open`, await textSecret("focus me not", key));
    mount(key);
    await userEvent.click(await screen.findByRole("button", { name: "Reveal secret" }));
    const heading = await screen.findByRole("heading", { name: /Here/ });
    await waitFor(() => expect(document.activeElement).toBe(heading));
    expect(heading.getAttribute("tabindex")).toBe("-1");
  });

  it("moves focus to the 'not available' heading when the secret was burned meanwhile", async () => {
    srv.on(`GET /api/secrets/${ID}`, status());
    mount(generateLinkKey()); // open → 404 (unmocked)
    await userEvent.click(await screen.findByRole("button", { name: "Reveal secret" }));
    const heading = await screen.findByRole("heading", { name: /isn't available/ });
    await waitFor(() => expect(document.activeElement).toBe(heading));
  });

  it("doesn't steal focus on load", async () => {
    srv.on(`GET /api/secrets/${ID}`, status());
    mount(generateLinkKey());
    await screen.findByRole("button", { name: "Reveal secret" });
    expect(document.activeElement).toBe(document.body);
  });
});

describe("SecretOpener: hidden when the page is left", () => {
  const leave = () => window.dispatchEvent(Object.assign(new Event("pagehide"), { persisted: true }));
  const comeBack = (persisted = true) => window.dispatchEvent(Object.assign(new Event("pageshow"), { persisted }));

  it("removes the plaintext from the DOM on pagehide and shows it again from memory", async () => {
    const key = generateLinkKey();
    srv.on(`GET /api/secrets/${ID}`, status());
    srv.on(`POST /api/secrets/${ID}/open`, await textSecret("hidden-on-leave", key));
    const { container } = mount(key);
    await userEvent.click(await screen.findByRole("button", { name: "Reveal secret" }));
    expect((await screen.findByLabelText("Secret content")).textContent).toBe("hidden-on-leave");
    // Laid out from the start (invisible), so hiding moves nothing.
    expect(container.querySelector(".concealed.is-off")).not.toBeNull();

    leave();
    // Synchronously (the page is frozen right after pagehide), and not merely CSS-hidden.
    expect(container.textContent).not.toContain("hidden-on-leave");
    expect(screen.queryByLabelText("Secret content")).toBeNull();
    expect(screen.getByText("Hidden when you left this page.")).toBeTruthy();
    // Copy and Hide can't be used meanwhile (kept in place, inert).
    expect(container.querySelector(".revealed-actions")!.hasAttribute("inert")).toBe(true);

    comeBack();
    const again = screen.getByRole("button", { name: "Show secret again" });
    expect(document.activeElement).toBe(again);

    const before = srv.calls.length;
    await userEvent.click(again);
    expect((await screen.findByLabelText("Secret content")).textContent).toBe("hidden-on-leave");
    expect(srv.calls.length).toBe(before); // no request: the one-time secret isn't lost
    await waitFor(() => expect(document.activeElement).toBe(screen.getByRole("heading", { name: "Here's your secret" })));
    expect(container.querySelector(".revealed-actions")!.hasAttribute("inert")).toBe(false);
  });

  it("a pageshow that isn't a restore moves no focus; nothing happens before a reveal", async () => {
    const key = generateLinkKey();
    srv.on(`GET /api/secrets/${ID}`, status());
    srv.on(`POST /api/secrets/${ID}/open`, await textSecret("x", key));
    mount(key);
    await screen.findByRole("button", { name: "Reveal secret" });
    leave();
    comeBack();
    expect(screen.queryByRole("button", { name: "Show secret again" })).toBeNull();
    await userEvent.click(screen.getByRole("button", { name: "Reveal secret" }));
    await screen.findByLabelText("Secret content");
    leave();
    (document.activeElement as HTMLElement | null)?.blur();
    comeBack(false);
    expect(document.activeElement).toBe(document.body);
    expect(screen.getByRole("button", { name: "Show secret again" })).toBeTruthy();
  });

  it("uses the reply wording for request replies", async () => {
    const key = generateLinkKey();
    srv.on(`GET /api/secrets/${ID}`, status());
    srv.on(`POST /api/secrets/${ID}/open`, await textSecret("reply text", key));
    srv.on("GET /api/config", testConfig());
    render(
      <ConfigProvider>
        <MemoryRouter initialEntries={[`/inbox/x`]}>
          <SecretOpener secretId={ID} linkKey={key} subject="reply" />
        </MemoryRouter>
      </ConfigProvider>,
    );
    await userEvent.click(await screen.findByRole("button", { name: /Reveal/ }));
    await screen.findByText("reply text");
    leave();
    expect(screen.getByRole("button", { name: "Show reply again" })).toBeTruthy();
    expect(document.body.textContent).not.toContain("reply text");
  });
});
