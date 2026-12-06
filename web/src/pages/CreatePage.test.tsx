// @vitest-environment jsdom
import { cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter } from "react-router";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type { AppConfig, CreateSecretRequest } from "../api";
import { ConfigProvider } from "../config";
import { b64uDecode } from "../crypto/encoding";
import { openEnvelope } from "../crypto/envelope";
import { encryptedSize } from "../crypto/file";
import { fakeServer, testConfig, type FakeServer } from "../test/server";
import { CreatePage } from "./CreatePage";

let srv: FakeServer;
let uploads: { url: string; headers: Record<string, string>; size: number }[];

class FakeXHR {
  url = "";
  headers: Record<string, string> = {};
  status = 204;
  responseText = "";
  upload: { onprogress?: (e: { loaded: number; total: number; lengthComputable: boolean }) => void } = {};
  onload?: () => void;
  onerror?: () => void;
  open(_m: string, u: string) {
    this.url = u;
  }
  setRequestHeader(k: string, v: string) {
    this.headers[k] = v;
  }
  getAllResponseHeaders() {
    return "";
  }
  send(b: Blob) {
    uploads.push({ url: this.url, headers: this.headers, size: b.size });
    queueMicrotask(() => this.onload?.());
  }
}

function mount(cfg: Partial<AppConfig> = {}, created: object = { id: "sec_12345678", expiresAt: "2030-01-01T00:00:00Z", receiptToken: "rcpt", uploadToken: null }) {
  srv.on("GET /api/config", testConfig(cfg));
  srv.on("POST /api/secrets", created);
  render(
    <ConfigProvider>
      <MemoryRouter>
        <CreatePage />
      </MemoryRouter>
    </ConfigProvider>,
  );
}

const lastCreate = () => srv.calls.filter((c) => c.method === "POST" && c.url === "/api/secrets").at(-1)!.body as CreateSecretRequest;
const linkValue = (label: string) => (screen.getByLabelText(label) as HTMLInputElement).value;

beforeEach(() => {
  srv = fakeServer();
  uploads = [];
  vi.stubGlobal("XMLHttpRequest", FakeXHR);
});
afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

describe("CreatePage", () => {
  it("encrypts in the browser and puts the key only in the link fragment", async () => {
    mount();
    const create = await screen.findByRole("button", { name: "Encrypt and create link" });
    expect((create as HTMLButtonElement).disabled).toBe(true);
    await userEvent.type(screen.getByLabelText("Secret", { exact: true }), "correct horse");
    await userEvent.click(create);
    await screen.findByRole("heading", { name: "Your link is ready" });

    const body = lastCreate();
    expect(body).toMatchObject({ expiresIn: 86400, oneTime: true, passwordProtected: false, hasFile: false, fileSize: 0 });
    expect(JSON.stringify(srv.calls)).not.toContain("correct horse");
    const link = new URL(linkValue("Secret link"));
    expect(link.pathname).toBe("/s/sec_12345678");
    const key = b64uDecode(link.hash.slice(1));
    expect(JSON.stringify(srv.calls)).not.toContain(link.hash.slice(1));
    expect((await openEnvelope(b64uDecode(body.ciphertext), key)).payload).toEqual({ v: 1, type: "text", text: "correct horse" });
    expect(linkValue("Tracking link")).toMatch(/\/receipt#rcpt$/);
  });

  it("sends the chosen options: multi-view, password, separate key, custom expiry", async () => {
    mount();
    await userEvent.type(await screen.findByLabelText("Secret", { exact: true }), "opts");
    await userEvent.click(screen.getByRole("switch", { name: /Delete after the first view/ }));
    await userEvent.click(screen.getByRole("switch", { name: /Require a password/ }));
    const create = screen.getByRole("button", { name: "Encrypt and create link" }) as HTMLButtonElement;
    expect(create.disabled).toBe(true); // password toggled on but empty
    await userEvent.type(screen.getByLabelText("Password", { exact: true }), "pw!");
    await userEvent.click(screen.getByRole("switch", { name: /Send the key separately/ }));
    await userEvent.selectOptions(screen.getByLabelText("Delete after", { exact: true }), "custom");
    const amount = screen.getByLabelText("Custom duration amount");
    await userEvent.clear(amount);
    await userEvent.type(amount, "3");
    await userEvent.selectOptions(screen.getByLabelText("Custom duration unit"), "86400");
    await userEvent.click(create);
    await screen.findByRole("heading", { name: "Your link is ready" });

    const body = lastCreate();
    expect(body).toMatchObject({ expiresIn: 3 * 86400, oneTime: false, passwordProtected: true });
    const link = linkValue("Link");
    expect(link).not.toContain("#");
    const key = b64uDecode(linkValue("Decryption key"));
    expect((await openEnvelope(b64uDecode(body.ciphertext), key, "pw!")).payload).toMatchObject({ text: "opts" });
    expect(screen.getByText(/give the recipient the password too/)).toBeTruthy();
    expect(screen.getByText(/Anyone with the link can open it until/)).toBeTruthy();
  });

  it("caps custom expiry at the server maximum and at least one minute", async () => {
    mount({ limits: { ...testConfig().limits, maxExpiry: 7 * 86400 } });
    await userEvent.type(await screen.findByLabelText("Secret", { exact: true }), "cap");
    await userEvent.selectOptions(screen.getByLabelText("Delete after", { exact: true }), "custom");
    const amount = screen.getByLabelText("Custom duration amount");
    await userEvent.clear(amount);
    await userEvent.type(amount, "999");
    await userEvent.selectOptions(screen.getByLabelText("Custom duration unit"), "86400");
    expect(screen.getByText("Capped at 1 week")).toBeTruthy();
    await userEvent.selectOptions(screen.getByLabelText("Custom duration unit"), "60");
    fireEvent.change(amount, { target: { value: "0" } });
    expect(screen.getByText("= 1 minute")).toBeTruthy();
    fireEvent.blur(amount);
    expect((amount as HTMLInputElement).value).toBe("1"); // normalised once the user leaves the box
    fireEvent.change(amount, { target: { value: "-5" } });
    expect(screen.getByText("= 1 minute")).toBeTruthy();
    // The browser's own min=1 validation blocks submitting "-5" until it is normalised on blur.
    expect((amount as HTMLInputElement).checkValidity()).toBe(false);
    fireEvent.blur(amount);
    expect((amount as HTMLInputElement).value).toBe("1");
    await userEvent.selectOptions(screen.getByLabelText("Custom duration unit"), "86400");
    await userEvent.click(screen.getByRole("button", { name: "Encrypt and create link" }));
    await screen.findByRole("heading", { name: "Your link is ready" });
    expect(lastCreate().expiresIn).toBe(86400);
  });

  it("the custom amount can be cleared and retyped", async () => {
    mount();
    await screen.findByLabelText("Secret", { exact: true });
    await userEvent.selectOptions(screen.getByLabelText("Delete after", { exact: true }), "custom");
    const amount = screen.getByLabelText("Custom duration amount") as HTMLInputElement;
    await userEvent.clear(amount);
    expect(amount.value).toBe("");
    await userEvent.type(amount, "5");
    expect(amount.value).toBe("5");
    expect(screen.getByText("= 5 hours")).toBeTruthy();
  });

  it("offers only presets within the maximum, and hides Custom when not allowed", async () => {
    mount({ limits: { ...testConfig().limits, expiries: [3600, 86400, 604800, 30 * 86400], maxExpiry: 604800, allowCustomExpiry: false, defaultExpiry: 3600 } });
    const select = await screen.findByLabelText("Delete after", { exact: true });
    const options = within(select).getAllByRole("option").map((o) => o.textContent);
    expect(options).toEqual(["1 hour", "1 day", "1 week"]);
    expect((select as HTMLSelectElement).value).toBe("3600");
  });

  it("refuses text that would exceed the size limit once encrypted", async () => {
    mount({ limits: { ...testConfig().limits, maxSecretBytes: 300 } });
    const ta = await screen.findByLabelText("Secret", { exact: true });
    // 300 bytes of envelope leave 223 for the JSON-escaped text (77 bytes of header, salt, IV, tag and wrapping).
    fireEvent.change(ta, { target: { value: "x".repeat(223) } });
    expect(screen.queryByRole("alert")).toBeNull();
    fireEvent.change(ta, { target: { value: "x".repeat(224) } });
    expect(screen.getByRole("alert").textContent).toMatch(/This text is 224 B\. The limit is 223 B/);
    expect((screen.getByRole("button", { name: "Encrypt and create link" }) as HTMLButtonElement).disabled).toBe(true);
    expect(ta.getAttribute("aria-invalid")).toBe("true");
    // Escapes count as sent: 111 quotes are 222 bytes in JSON (fits), 112 are 224 (too long).
    fireEvent.change(ta, { target: { value: '"'.repeat(111) + "x" } });
    expect(screen.queryByRole("alert")).toBeNull();
    fireEvent.change(ta, { target: { value: '"'.repeat(112) } });
    expect(screen.getByRole("alert").textContent).toMatch(/This text is 224 B\. The limit is 223 B/);
  });

  it("signed out with sign-in available: the smaller anonymous limit applies, and the message offers signing in", async () => {
    mount({ auth: { ...testConfig().auth, enabled: true }, limits: { ...testConfig().limits, maxSecretBytes: 300, maxSecretBytesSignedIn: 2048 } });
    const ta = await screen.findByLabelText("Secret", { exact: true });
    fireEvent.change(ta, { target: { value: "x".repeat(224) } });
    expect(screen.getByRole("alert").textContent).toBe("This text is 224 B. The limit is 223 B; share it as a file instead. Sign in to share up to 1.9 KB of text.");
    expect((screen.getByRole("button", { name: "Encrypt and create link" }) as HTMLButtonElement).disabled).toBe(true);
  });

  it("signed in: the server's (signed-in) limit applies and no sign-in hint is shown", async () => {
    mount({
      auth: { ...testConfig().auth, enabled: true },
      user: { email: "a@example.com", name: "A" } as AppConfig["user"],
      limits: { ...testConfig().limits, maxSecretBytes: 300, maxSecretBytesSignedIn: 300 },
    });
    const ta = await screen.findByLabelText("Secret", { exact: true });
    fireEvent.change(ta, { target: { value: "x".repeat(224) } });
    expect(screen.getByRole("alert").textContent).not.toMatch(/Sign in/);
  });

  it("no sign-in hint when auth is off, even if the server reports a larger signed-in limit", async () => {
    mount({ limits: { ...testConfig().limits, maxSecretBytes: 300, maxSecretBytesSignedIn: 2048 } });
    const ta = await screen.findByLabelText("Secret", { exact: true });
    fireEvent.change(ta, { target: { value: "x".repeat(224) } });
    expect(screen.getByRole("alert").textContent).not.toMatch(/Sign in/);
  });

  it("encrypts and uploads a file with its note; the server never sees the name or content", async () => {
    mount({}, { id: "sec_file1234", expiresAt: "2030-01-01T00:00:00Z", receiptToken: null, uploadToken: "up-tok" });
    await userEvent.click(await screen.findByRole("tab", { name: "File" }));
    const input = document.querySelector('input[type="file"]') as HTMLInputElement;
    const file = new File(["top secret file body"], "plan.txt", { type: "text/plain" });
    await userEvent.upload(input, file);
    expect(screen.getByText("plan.txt")).toBeTruthy();
    await userEvent.type(screen.getByLabelText(/^Note/), "page 2");
    await userEvent.click(screen.getByRole("button", { name: "Encrypt and create link" }));
    await screen.findByRole("heading", { name: "Your link is ready" });

    const body = lastCreate();
    expect(body).toMatchObject({ hasFile: true, fileSize: encryptedSize(file.size) });
    expect(JSON.stringify(body)).not.toMatch(/plan\.txt|page 2|top secret/);
    expect(uploads).toEqual([{ url: "/api/secrets/sec_file1234/file", headers: { "X-Hush-Client": "1", "X-Upload-Token": "up-tok", "Content-Type": "application/octet-stream" }, size: encryptedSize(file.size) }]);
    expect(screen.queryByLabelText("Tracking link")).toBeNull(); // no receipt token returned
  });

  it("rejects files over the limit before encrypting anything", async () => {
    mount({ limits: { ...testConfig().limits, maxFileBytes: 1024 } });
    await userEvent.click(await screen.findByRole("tab", { name: "File" }));
    await userEvent.upload(document.querySelector('input[type="file"]') as HTMLInputElement, new File([new Uint8Array(1009)], "big.bin"));
    expect(screen.getByRole("alert").textContent).toMatch(/big\.bin is 1009 B\. Files can be up to 1\.0 KB/);
    expect((screen.getByRole("button", { name: "Encrypt and create link" }) as HTMLButtonElement).disabled).toBe(true);
    // 1008 bytes + 16-byte tag = exactly 1 KiB: allowed.
    await userEvent.upload(document.querySelector('input[type="file"]') as HTMLInputElement, new File([new Uint8Array(1008)], "ok.bin"));
    expect(screen.queryByRole("alert")).toBeNull();
  });

  it("shows server errors without losing the form", async () => {
    mount();
    srv.on("POST /api/secrets", () => Response.json({ error: "too many requests, slow down", code: "rate_limited" }, { status: 429 }));
    await userEvent.type(await screen.findByLabelText("Secret", { exact: true }), "keep me");
    await userEvent.click(screen.getByRole("button", { name: "Encrypt and create link" }));
    expect(await screen.findByText(/too many requests/i)).toBeTruthy();
    expect((screen.getByLabelText("Secret", { exact: true }) as HTMLTextAreaElement).value).toBe("keep me");
  });

  it("'Share another secret' resets the form", async () => {
    mount();
    await userEvent.type(await screen.findByLabelText("Secret", { exact: true }), "first");
    await userEvent.click(screen.getByRole("button", { name: "Encrypt and create link" }));
    await userEvent.click(await screen.findByRole("button", { name: "Share another secret" }));
    expect((screen.getByLabelText("Secret", { exact: true }) as HTMLTextAreaElement).value).toBe("");
  });

  it("read-only instances show no create form", async () => {
    mount({ features: { ...testConfig().features, readOnly: true } });
    expect(await screen.findByRole("heading", { name: "Open a shared secret" })).toBeTruthy();
    expect(screen.queryByRole("button", { name: "Encrypt and create link" })).toBeNull();
  });

  it("asks to sign in when creating requires it", async () => {
    mount({ auth: { enabled: true, loginUrl: "/auth/login", logoutUrl: "/auth/logout", requireForCreate: true } });
    await screen.findByRole("heading", { name: "Share a secret safely" });
    expect(screen.queryByRole("button", { name: "Encrypt and create link" })).toBeNull();
    expect(screen.getAllByRole("link", { name: /Sign in/ }).length).toBeGreaterThan(0);
  });

  it("hides the file tab when files are disabled", async () => {
    mount({ features: { ...testConfig().features, files: false } });
    await screen.findByLabelText("Secret", { exact: true });
    expect(screen.queryByRole("tab", { name: "File" })).toBeNull();
  });

  it("moves focus to the result's heading once the link is ready", async () => {
    mount();
    await userEvent.type(await screen.findByLabelText("Secret", { exact: true }), "s3cret");
    await userEvent.click(screen.getByRole("button", { name: "Encrypt and create link" }));
    const heading = await screen.findByRole("heading", { name: "Your link is ready" });
    await waitFor(() => expect(document.activeElement).toBe(heading));
    // Next stop for the keyboard: the link itself.
    await userEvent.tab();
    expect(document.activeElement).toBe(screen.getByLabelText("Secret link"));
  });

  it("Text/File is a WAI-ARIA tablist: one tab stop, arrows/Home/End switch, a labelled tabpanel", async () => {
    mount();
    const text = await screen.findByRole("tab", { name: "Text" });
    const file = screen.getByRole("tab", { name: "File" });
    expect(text.getAttribute("tabindex")).toBe("0");
    expect(file.getAttribute("tabindex")).toBe("-1");
    const panel = screen.getByRole("tabpanel");
    expect(text.getAttribute("aria-controls")).toBe(panel.id);
    expect(panel.getAttribute("aria-labelledby")).toBe(text.id);
    expect(within(panel).getByLabelText("Secret", { exact: true })).toBeTruthy();

    text.focus();
    await userEvent.keyboard("{ArrowRight}");
    expect(document.activeElement).toBe(file);
    expect(file.getAttribute("aria-selected")).toBe("true");
    expect(file.getAttribute("tabindex")).toBe("0");
    expect(text.getAttribute("tabindex")).toBe("-1");
    expect(screen.getByRole("tabpanel").getAttribute("aria-labelledby")).toBe(file.id);
    expect(within(screen.getByRole("tabpanel")).getByLabelText(/^Note/)).toBeTruthy();
    await userEvent.keyboard("{ArrowRight}"); // wraps around
    expect(document.activeElement).toBe(text);
    expect(text.getAttribute("aria-selected")).toBe("true");
    await userEvent.keyboard("{End}");
    expect(document.activeElement).toBe(file);
    await userEvent.keyboard("{Home}");
    expect(document.activeElement).toBe(text);
    await userEvent.keyboard("{ArrowLeft}");
    expect(document.activeElement).toBe(file);
    // Tab leaves the tablist for the panel's content.
    await userEvent.tab();
    expect(document.activeElement?.closest("[role=tabpanel]")).toBeTruthy();
  });
});
