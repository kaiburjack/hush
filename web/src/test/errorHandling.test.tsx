// @vitest-environment jsdom
/**
 * Regression tests for the error-handling audit (review6), web side: H2, H4, M6, M7, M8, L11 and
 * L12. Ported from the audit's probes (P1–P4), which demonstrated the broken behaviour; these pin
 * down the fixed one.
 */
import { cleanup, render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter, Route, Routes } from "../lib/router";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { ApiError, downloadEncrypted, type AppConfig, type SecretStatus } from "../api";
import { Layout } from "../components/Layout";
import { NotFoundPage } from "../components/ui";
import { ConfigProvider } from "../config";
import { b64uEncode } from "../crypto/encoding";
import { generateLinkKey, type FilePayload } from "../crypto/envelope";
import { encryptedSize, generateFileNonce } from "../crypto/file";
import { encodeRespondFragment, generateRequestKeyPair, publicKeyFingerprint, sealRequestTexts } from "../crypto/request";
import { UiError, describeError, isTransient } from "../i18n/errors";
import { cryptoSupport } from "../lib/cryptoSupport";
import { listReceipts } from "../lib/receiptStore";
import { resetStatuses } from "../lib/requestStatus";
import { saveRequest, type StoredRequest } from "../lib/requestStore";
import { downloadAndDecryptFile, uploadSealedFile, type SealedSecret } from "../lib/secrets";
import { CreatePage } from "../pages/CreatePage";
import { DashboardPage } from "../pages/DashboardPage";
import { InboxPage } from "../pages/InboxPage";
import { OpenPage } from "../pages/OpenPage";
import { RequestCreatePage } from "../pages/RequestCreatePage";
import { RespondPage } from "../pages/RespondPage";
import { fakeServer, testConfig, type FakeServer } from "./server";

let srv: FakeServer;
/** Every upload attempt: its headers and body, to prove retries resend the same thing. */
let sends: { headers: Record<string, string>; body: unknown }[];
/**
 * Planned upload outcomes: "fail" = network error, "dup" = 409 already_uploaded, "busy" = 409
 * upload_in_progress (Retry-After: busyAfter), "slow" = 408 too_slow, "ok" = 204.
 */
let xhrPlan: ("fail" | "dup" | "busy" | "slow" | "ok")[];
let busyAfter: string | null;

class PlannedXHR {
  upload: { onprogress: ((e: unknown) => void) | null; onload: (() => void) | null } = { onprogress: null, onload: null };
  onerror: (() => void) | null = null;
  onload: (() => void) | null = null;
  onabort: (() => void) | null = null;
  status = 204;
  responseText = "";
  private headers: Record<string, string> = {};
  private retryAfter: string | null = null;
  open() {}
  setRequestHeader(k: string, v: string) {
    this.headers[k] = v;
  }
  getResponseHeader(name: string) {
    return name === "Retry-After" ? this.retryAfter : null;
  }
  getAllResponseHeaders() {
    return this.retryAfter === null ? "" : `retry-after: ${this.retryAfter}\r\n`;
  }
  abort() {
    this.onabort?.();
  }
  send(body: unknown) {
    sends.push({ headers: this.headers, body });
    const outcome = xhrPlan.shift() ?? "ok";
    setTimeout(() => {
      if (outcome === "fail") return this.onerror?.();
      const fail = (status: number, code: string) => {
        this.status = status;
        this.responseText = JSON.stringify({ error: "raw server text", code });
      };
      if (outcome === "dup") fail(409, "already_uploaded");
      if (outcome === "busy") {
        fail(409, "upload_in_progress");
        this.retryAfter = busyAfter;
      }
      if (outcome === "slow") fail(408, "too_slow");
      this.onload?.();
    }, 0);
  }
}

const signedIn: Partial<AppConfig> = {
  auth: { enabled: true, loginUrl: "/auth/login", logoutUrl: "/auth/logout", requireForCreate: false },
  user: { email: "me@example.com", emailVerified: true },
};

function mountApp(path: string, cfg: Partial<AppConfig> = {}) {
  srv.on("GET /api/config", testConfig(cfg));
  window.history.replaceState(null, "", path);
  const [pathname] = path.split("#");
  return render(
    <ConfigProvider>
      <MemoryRouter initialEntries={[pathname!]}>
        <Routes>
          <Route element={<Layout />}>
            <Route index element={<CreatePage />} />
            <Route path="s/:id" element={<OpenPage />} />
            <Route path="request" element={<RequestCreatePage />} />
            <Route path="r/:id" element={<RespondPage />} />
            <Route path="inbox/:id" element={<InboxPage />} />
            <Route path="dashboard" element={<DashboardPage />} />
            <Route path="*" element={<NotFoundPage />} />
          </Route>
        </Routes>
      </MemoryRouter>
    </ConfigProvider>,
  );
}

const SID = "sec_ABCDEFGH";
const RID = "req_ABCDEFGH";
const future = (s = 3600) => new Date(Date.now() + s * 1000).toISOString();
const status = (over: Partial<SecretStatus> = {}): SecretStatus => ({
  id: SID, oneTime: true, hasFile: false, fileSize: 0, passwordProtected: false, expiresAt: future(), ready: true, ...over,
});

/** Text that is actually shown (hidden reserve layers and label variants stay in the DOM). */
const shown = (text: string | RegExp) => (_: string, el: Element | null) =>
  !!el &&
  !el.closest('[aria-hidden="true"]') &&
  [...el.childNodes].some((n) => n.nodeType === 3) &&
  (typeof text === "string" ? el.textContent === text : text.test(el.textContent ?? ""));

async function pickFile() {
  await userEvent.click(await screen.findByRole("tab", { name: "File" }));
  const input = document.querySelector('input[type="file"]') as HTMLInputElement;
  await userEvent.upload(input, new File(["hello world"], "db.txt", { type: "text/plain" }));
}

/** An open request and the link fragment to answer it. */
async function openRequest(over: Record<string, unknown> = {}) {
  const kp = await generateRequestKeyPair();
  const fp = await publicKeyFingerprint(kp.publicKey);
  const sealed = await sealRequestTexts("the file, please", "");
  srv.on(`GET /api/requests/${RID}`, {
    id: RID, label: sealed.label, publicKey: b64uEncode(kp.publicKey), expiresAt: future(86400), status: "open", requestedBy: "a@b.c", ...over,
  });
  return `/r/${RID}#${encodeRespondFragment(fp, sealed.labelKey)}`;
}

async function storedRequest(id: string): Promise<StoredRequest> {
  const kp = await generateRequestKeyPair();
  const rec: StoredRequest = {
    v: 2, id, privateKey: b64uEncode(kp.ecPrivateKeyPkcs8), pqSeed: b64uEncode(kp.pqSeed), publicKey: b64uEncode(kp.publicKey),
    manageToken: "manage-token-0123456789", labelKey: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", label: "x", createdAt: new Date().toISOString(), expiresAt: future(86400),
  };
  saveRequest(rec);
  return rec;
}

/** Replaces crypto.subtle with nothing, as on a plain-HTTP page (keeps getRandomValues). */
function dropSubtle(secure = true) {
  const real = globalThis.crypto;
  vi.stubGlobal("crypto", { getRandomValues: real.getRandomValues.bind(real), subtle: undefined });
  vi.stubGlobal("isSecureContext", secure);
}

beforeEach(() => {
  localStorage.clear();
  sessionStorage.clear();
  resetStatuses();
  srv = fakeServer();
  sends = [];
  xhrPlan = [];
  busyAfter = null;
  vi.stubGlobal("XMLHttpRequest", PlannedXHR);
});
afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
});

describe("H2 (P1): an upload retry after a lost success answer", () => {
  it("CreatePage: already_uploaded on Retry upload means done; the link is shown and the secret kept", async () => {
    srv.on("POST /api/secrets", { id: SID, expiresAt: future(86400), receiptToken: "rcpt-token-0123456789", uploadToken: "upl" });
    xhrPlan = ["fail", "dup"];
    mountApp("/");
    await pickFile();
    await userEvent.click(screen.getByRole("button", { name: "Encrypt and create link" }));
    await userEvent.click(await screen.findByRole("button", { name: "Retry upload" }));
    expect(await screen.findByRole("heading", { name: "Your link is ready" })).toBeTruthy();
    expect(sends).toHaveLength(2);
    expect(srv.count("POST /api/secrets")).toBe(1);
    expect(srv.count("DELETE /api/receipts")).toBe(0);
  });

  it("RespondPage: already_uploaded on Retry upload reaches 'Sent'; same token, same ciphertext, one reply", async () => {
    const link = await openRequest();
    srv.on(`POST /api/requests/${RID}/response`, () => Response.json({ secretId: "resp_1234567", uploadToken: "upload-token-xyz" }, { status: 201 }));
    xhrPlan = ["fail", "dup"];
    mountApp(link);
    await pickFile();
    await userEvent.click(screen.getByRole("button", { name: "Encrypt and send" }));
    await userEvent.click(await screen.findByRole("button", { name: "Retry upload" }));
    expect(await screen.findByRole("heading", { name: "Sent" })).toBeTruthy();
    expect(srv.count(`POST /api/requests/${RID}/response`)).toBe(1);
    expect(sends).toHaveLength(2);
    expect(sends[1]!.headers["X-Upload-Token"]).toBe("upload-token-xyz");
    expect(sends[1]!.headers).toEqual(sends[0]!.headers);
    expect(sends[1]!.body).toBe(sends[0]!.body);
  });

  it("upload_in_progress is waited out (Retry-After) and retried with the same token and body", async () => {
    srv.on("POST /api/secrets", { id: SID, expiresAt: future(86400), receiptToken: null, uploadToken: "upl" });
    xhrPlan = ["busy", "ok"];
    busyAfter = "1";
    mountApp("/");
    await pickFile();
    await userEvent.click(screen.getByRole("button", { name: "Encrypt and create link" }));
    expect(await screen.findByText(shown("Waiting for the previous attempt to finish"))).toBeTruthy();
    expect(await screen.findByRole("heading", { name: "Your link is ready" }, { timeout: 3000 })).toBeTruthy();
    expect(sends).toHaveLength(2);
    expect(sends[1]!.body).toBe(sends[0]!.body);
    expect(sends[1]!.headers["X-Upload-Token"]).toBe("upl");
  });

  it("gives up after a few waits and leaves the retry to the user", async () => {
    const sealed: SealedSecret = { ciphertext: "c", envelopeBytes: 1, passwordProtected: false, file: new Blob(["x"]), fileSize: 1 };
    xhrPlan = ["busy", "busy", "busy", "busy", "busy"];
    busyAfter = "0";
    const phases: string[] = [];
    const e = await uploadSealedFile("s", "t", sealed, (p) => phases.push(p)).catch((x: unknown) => x);
    expect(e).toMatchObject({ code: "upload_in_progress" });
    expect(sends).toHaveLength(4);
    expect(phases.filter((p) => p === "waiting")).toHaveLength(3);
  });

  it("doesn't wait out a Retry-After longer than the cap", async () => {
    const sealed: SealedSecret = { ciphertext: "c", envelopeBytes: 1, passwordProtected: false, file: new Blob(["x"]), fileSize: 1 };
    xhrPlan = ["busy"];
    busyAfter = "120";
    const e = await uploadSealedFile("s", "t", sealed).catch((x: unknown) => x);
    expect(e).toMatchObject({ code: "upload_in_progress", retryAfter: 120 });
    expect(sends).toHaveLength(1);
  });

  it("a wait can be cancelled", async () => {
    const sealed: SealedSecret = { ciphertext: "c", envelopeBytes: 1, passwordProtected: false, file: new Blob(["x"]), fileSize: 1 };
    xhrPlan = ["busy"];
    busyAfter = "20";
    const ac = new AbortController();
    const p = uploadSealedFile("s", "t", sealed, (phase) => phase === "waiting" && ac.abort(), { signal: ac.signal }).catch((x: unknown) => x);
    expect(await p).toMatchObject({ code: "cancelled" });
    expect(sends).toHaveLength(1);
  });

  it("L11: a too_slow upload is explained and can be retried", async () => {
    srv.on("POST /api/secrets", { id: SID, expiresAt: future(86400), receiptToken: null, uploadToken: "upl" });
    xhrPlan = ["slow", "ok"];
    mountApp("/");
    await pickFile();
    await userEvent.click(screen.getByRole("button", { name: "Encrypt and create link" }));
    expect(await screen.findByText(shown(/connection was too slow, so the server stopped the upload/))).toBeTruthy();
    expect(screen.queryByText(/raw server text/)).toBeNull();
    await userEvent.click(screen.getByRole("button", { name: "Retry upload" }));
    expect(await screen.findByRole("heading", { name: "Your link is ready" })).toBeTruthy();
  });
});

describe("H4 (P2): no WebCrypto (plain-HTTP deployment)", () => {
  it("detects the missing API and tells an insecure page from an old browser", () => {
    expect(cryptoSupport()).toBe("ok");
    dropSubtle(false);
    expect(cryptoSupport()).toBe("insecure");
    vi.stubGlobal("isSecureContext", true);
    expect(cryptoSupport()).toBe("missing");
  });

  it("open: explains the problem before anything is fetched, so the one-time secret survives", async () => {
    dropSubtle(false);
    srv.on(`GET /api/secrets/${SID}`, status());
    mountApp(`/s/${SID}#${b64uEncode(generateLinkKey())}`);
    expect(await screen.findByRole("heading", { name: "This page needs a secure (HTTPS) connection" })).toBeTruthy();
    expect(screen.getByText(/any link you have still works/)).toBeTruthy();
    expect(screen.queryByRole("button", { name: "Reveal secret" })).toBeNull();
    expect(screen.queryByText(/Something unexpected went wrong/)).toBeNull();
    expect(srv.count(`POST /api/secrets/${SID}/open`)).toBe(0);
    expect(srv.count(`GET /api/secrets/${SID}`)).toBe(0);
  });

  it("respond: an unsupported browser is not reported as tampering", async () => {
    const link = await openRequest();
    dropSubtle(true);
    mountApp(link);
    expect(await screen.findByRole("heading", { name: "This browser can't encrypt" })).toBeTruthy();
    expect(screen.queryByText("This request may have been tampered with")).toBeNull();
    expect(srv.count(`GET /api/requests/${RID}`)).toBe(0);
  });

  it.each([
    ["create", "/"],
    ["request", "/request"],
    ["inbox", `/inbox/${RID}`],
  ])("%s: shows the same explanation instead of the form", async (_, path) => {
    dropSubtle(false);
    mountApp(path);
    expect(await screen.findByRole("heading", { name: "This page needs a secure (HTTPS) connection" })).toBeTruthy();
    expect(screen.queryByRole("button", { name: /Encrypt|Create request link/ })).toBeNull();
  });

  it("is translated", async () => {
    const { translateIn } = await import("../i18n/core");
    expect(translateIn("de", "crypto.insecureTitle")).toMatch(/HTTPS/);
    expect(translateIn("de", "crypto.missingBody")).toMatch(/Ihr Browser/);
  });
});

describe("M8 (P3): a proxy's 502/504 on the one-time open", () => {
  it.each([502, 504])("%i says the secret may have been opened and offers no blind retry", async (code) => {
    srv.on(`GET /api/secrets/${SID}`, status());
    srv.on(`POST /api/secrets/${SID}/open`, () => new Response("<html>Gateway error</html>", { status: code, headers: { "Content-Type": "text/html" } }));
    mountApp(`/s/${SID}#${b64uEncode(generateLinkKey())}`);
    await userEvent.click(await screen.findByRole("button", { name: "Reveal secret" }));
    expect(await screen.findByText(/may have been opened/)).toBeTruthy();
    expect(screen.queryByText(/temporarily unavailable/)).toBeNull();
    expect(screen.queryByRole("button", { name: "Try again" })).toBeNull();
    expect(srv.count(`POST /api/secrets/${SID}/open`)).toBe(1);
  });

  it("our own 503 unavailable (nothing consumed) still offers Try again", async () => {
    srv.on(`GET /api/secrets/${SID}`, status());
    srv.on(`POST /api/secrets/${SID}/open`, () => Response.json({ error: "draining", code: "unavailable" }, { status: 503 }));
    mountApp(`/s/${SID}#${b64uEncode(generateLinkKey())}`);
    await userEvent.click(await screen.findByRole("button", { name: "Reveal secret" }));
    expect(await screen.findByText(/temporarily unavailable/)).toBeTruthy();
    expect(screen.getByRole("button", { name: "Try again" })).toBeTruthy();
  });

  it("a proxy 504 on a reply marks it as possibly delivered", async () => {
    const link = await openRequest();
    let posts = 0;
    srv.on(`POST /api/requests/${RID}/response`, () =>
      ++posts === 1 ? new Response("<html>504</html>", { status: 504 }) : Response.json({ error: "x", code: "conflict" }, { status: 409 }),
    );
    mountApp(link);
    await userEvent.type(await screen.findByLabelText("Secret"), "the answer");
    await userEvent.click(screen.getByRole("button", { name: "Encrypt and send" }));
    await userEvent.click(await screen.findByRole("button", { name: "Send again" }));
    expect(await screen.findByText(/Your earlier attempt most likely arrived/)).toBeTruthy();
    expect(posts).toBe(2);
  });
});

describe("M6: a reply whose file is still uploading (status fulfilling)", () => {
  it("respond: the request is reported as taken, with the file still on its way", async () => {
    const link = await openRequest({ status: "fulfilling" });
    mountApp(link);
    expect(await screen.findByText(/their file is still uploading/)).toBeTruthy();
    expect(screen.queryByRole("button", { name: "Encrypt and send" })).toBeNull();
  });

  it("inbox: says a reply is on its way, doesn't try to open it, and keeps checking", async () => {
    vi.useFakeTimers({ toFake: ["setInterval", "clearInterval"] });
    await storedRequest(RID);
    let n = 0;
    srv.on(`GET /api/requests/${RID}/response`, () =>
      Response.json({ status: "fulfilling", secretId: "resp_1234567", ephemeralPublicKey: null, fulfilledAt: null, n: n++ }),
    );
    mountApp(`/inbox/${RID}`);
    expect(await screen.findByRole("heading", { name: "A reply is on its way" })).toBeTruthy();
    expect(screen.getByText(shown("Reply uploading"))).toBeTruthy();
    expect(srv.count("GET /api/secrets/resp_1234567")).toBe(0);
    const before = srv.count(`GET /api/requests/${RID}/response`);
    vi.advanceTimersByTime(15_000);
    await waitFor(() => expect(srv.count(`GET /api/requests/${RID}/response`)).toBeGreaterThan(before));
    expect(srv.count("GET /api/secrets/resp_1234567")).toBe(0);
    vi.useRealTimers();
  });

  it("request list: the phase reads 'Reply uploading' and the inbox stays reachable", async () => {
    await storedRequest(RID);
    srv.on(`GET /api/requests/${RID}/response`, { status: "fulfilling", secretId: null, ephemeralPublicKey: null, fulfilledAt: null });
    mountApp("/request");
    expect(await screen.findByText(shown("Reply uploading"))).toBeTruthy();
    expect(screen.getByText("A reply's file is still uploading")).toBeTruthy();
    expect(screen.getByRole("link", { name: "Open inbox" })).toBeTruthy();
  });

  it("a reply that may have arrived with a file explains the reopening", async () => {
    const link = await openRequest();
    let posts = 0;
    srv.on(`POST /api/requests/${RID}/response`, () =>
      ++posts === 1 ? Promise.reject(new TypeError("offline")) : Response.json({ error: "x", code: "conflict" }, { status: 409 }),
    );
    mountApp(link);
    await pickFile();
    await userEvent.click(screen.getByRole("button", { name: "Encrypt and send" }));
    await userEvent.click(await screen.findByRole("button", { name: "Send again" }));
    expect(await screen.findByText(shown(/the request reopens after a while/))).toBeTruthy();
    expect(sends).toHaveLength(0);
  });
});

describe("M7: sign-out the server couldn't revoke everywhere", () => {
  it("shows a notice on the next page, once, and it can be dismissed", async () => {
    vi.spyOn(console, "error").mockImplementation(() => {}); // jsdom: "navigation not implemented"
    srv.on("POST /auth/logout", { redirect: "/", revoked: false });
    const view = mountApp("/", signedIn);
    await userEvent.click(await screen.findByRole("button", { name: "Sign out" }));
    await waitFor(() => expect(srv.count("POST /auth/logout")).toBe(1));
    await waitFor(() => expect(sessionStorage.length).toBe(1));
    view.unmount();

    // The page sign-out navigated to.
    const next = mountApp("/");
    expect(await screen.findByText("Signed out on this device only")).toBeTruthy();
    expect(screen.getByText(/couldn't end the session everywhere/)).toBeTruthy();
    // Cleared by an effect after the first render (shown once).
    await waitFor(() => expect(sessionStorage.length).toBe(0));
    await userEvent.click(screen.getByRole("button", { name: "Dismiss" }));
    expect(screen.queryByText("Signed out on this device only")).toBeNull();
    next.unmount();
    mountApp("/");
    await screen.findByRole("button", { name: "Encrypt and create link" });
    expect(screen.queryByText("Signed out on this device only")).toBeNull();
  });

  it.each([{ redirect: "/", revoked: true }, { redirect: "/" }])("no notice for %j", async (body) => {
    vi.spyOn(console, "error").mockImplementation(() => {});
    srv.on("POST /auth/logout", body);
    mountApp("/", signedIn);
    await userEvent.click(await screen.findByRole("button", { name: "Sign out" }));
    await waitFor(() => expect(srv.count("POST /auth/logout")).toBe(1));
    await new Promise((r) => setTimeout(r, 20));
    expect(sessionStorage.length).toBe(0);
  });
});

describe("L11: too_slow (408)", () => {
  it("has its own message in both languages and is retryable by hand", () => {
    const e = new ApiError(408, "too_slow", "raw");
    expect(describeError(e, {}, "en")).toMatch(/too slow/);
    expect(describeError(e, {}, "de")).toMatch(/zu langsam/);
    expect(isTransient(e)).toBe(true);
  });
});

describe("L12", () => {
  it("P4: a malformed reply key from the server gets a specific message, not the crash page", async () => {
    await storedRequest(RID);
    srv.on(`GET /api/requests/${RID}/response`, { status: "fulfilled", secretId: "resp_1234567", ephemeralPublicKey: "!!not-base64!!", fulfilledAt: new Date().toISOString() });
    vi.spyOn(console, "warn").mockImplementation(() => {});
    mountApp(`/inbox/${RID}`);
    expect(await screen.findByText(/the key the server sent for it is damaged/)).toBeTruthy();
    expect(screen.queryByText("Something went wrong on this page")).toBeNull();
  });

  it("inbox: cancelling can't be sent twice", async () => {
    await storedRequest(RID);
    srv.on(`GET /api/requests/${RID}/response`, { status: "open", secretId: null, ephemeralPublicKey: null, fulfilledAt: null });
    let release: () => void = () => {};
    srv.on(`DELETE /api/requests/${RID}`, () => new Promise<Response>((r) => (release = () => r(new Response(null, { status: 204 })))));
    mountApp(`/inbox/${RID}`);
    await userEvent.click(await screen.findByRole("button", { name: "Cancel request" }));
    const confirm = screen.getByRole("group", { name: "Confirm cancellation" }).querySelector("button")!;
    await userEvent.click(confirm);
    expect(confirm.disabled).toBe(true);
    expect(screen.getByText(shown("Cancelling…"))).toBeTruthy();
    await userEvent.click(confirm);
    expect(srv.count(`DELETE /api/requests/${RID}`)).toBe(1);
    release();
  });

  it.each([
    ["not a list", { items: "nope" }],
    ["a malformed item", { items: [{ secretId: 3 }] }],
    ["no object", null],
  ])("dashboard: %s ends in an error with Try again, not an endless spinner", async (_, body) => {
    srv.on("GET /api/me/secrets", () => Response.json(body));
    srv.on("GET /api/me/requests", { items: [] });
    mountApp("/dashboard", signedIn);
    expect(await screen.findByText(/answer this page doesn't understand/)).toBeTruthy();
    expect(screen.queryByText("Loading your links")).toBeNull();
  });

  it("dashboard: a malformed request list is caught too", async () => {
    srv.on("GET /api/me/secrets", { items: [] });
    srv.on("GET /api/me/requests", { items: [{ id: "r", label: "", status: "bogus", createdAt: "x", expiresAt: "y", fulfilledAt: null }] });
    mountApp("/dashboard", signedIn);
    expect(await screen.findByText(/answer this page doesn't understand/)).toBeTruthy();
  });

  it("validates create, request and reply answers", async () => {
    srv.on("POST /api/secrets", { id: 5 });
    mountApp("/");
    await userEvent.type(await screen.findByLabelText("Secret"), "x");
    await userEvent.click(screen.getByRole("button", { name: "Encrypt and create link" }));
    expect(await screen.findByText(/answer this page doesn't understand/)).toBeTruthy();
    expect(screen.queryByRole("heading", { name: "Your link is ready" })).toBeNull();
  });

  it("a failed decryption stops the download (no transfer slot kept busy)", async () => {
    const fileKey = await crypto.subtle.generateKey({ name: "AES-GCM", length: 256 }, false, ["encrypt", "decrypt"]);
    const payload: FilePayload = { v: 1, type: "file", name: "a.bin", mime: "application/octet-stream", size: 1600, chunkSize: 16, nonce: generateFileNonce() };
    const total = encryptedSize(1600, 16);
    let pulls = 0;
    const cancel = vi.fn();
    const body = new ReadableStream<Uint8Array>({
      pull(ctrl) {
        pulls++;
        ctrl.enqueue(new Uint8Array(32)); // garbage: fails authentication at the first chunk
      },
      cancel,
    });
    srv.on(`GET /api/secrets/${SID}/file`, () => new Response(body));
    const e = await downloadAndDecryptFile(
      { envelope: new Uint8Array(), downloadUrl: `/api/secrets/${SID}/file`, downloadToken: "t", fileSize: total, oneTime: true },
      payload,
      { fileKey } as never,
    ).catch((x: unknown) => x);
    expect(e).toMatchObject({ name: "DecryptError" });
    expect(cancel).toHaveBeenCalled();
    expect(pulls).toBeLessThan(10); // of total / 32 = 100
  });

  it("a body that can't be streamed has its own (translated) message", async () => {
    srv.on("GET /api/secrets/x/file", () => new Response(null));
    const e = await downloadEncrypted("/api/secrets/x/file", null).catch((x: unknown) => x);
    expect(e).toBeInstanceOf(UiError);
    expect(describeError(e, {}, "de")).toBe("Dieser Browser kann Downloads nicht streamen.");
  });

  it("a stalled upload says so (err.uploadStalled), not the generic timeout", async () => {
    const { UPLOAD_OVERRIDES } = await import("../i18n/errors");
    expect(describeError(new ApiError(0, "timeout", "x"), UPLOAD_OVERRIDES, "en")).toMatch(/upload stopped making progress/);
  });

  it("a tracking link this browser couldn't store is pointed out", async () => {
    srv.on("POST /api/secrets", { id: SID, expiresAt: future(86400), receiptToken: "rcpt-token-0123456789", uploadToken: null });
    mountApp("/");
    await userEvent.type(await screen.findByLabelText("Secret"), "x");
    vi.spyOn(Storage.prototype, "setItem").mockImplementation(() => {
      throw new DOMException("full", "QuotaExceededError");
    });
    await userEvent.click(screen.getByRole("button", { name: "Encrypt and create link" }));
    expect(await screen.findByRole("heading", { name: "Your link is ready" })).toBeTruthy();
    expect(screen.getByText(/couldn't save the tracking link/)).toBeTruthy();
    expect(screen.getByLabelText("Tracking link")).toBeTruthy();
    expect(listReceipts()).toEqual([]);
  });

  it("no notice when the tracking link was stored", async () => {
    srv.on("POST /api/secrets", { id: SID, expiresAt: future(86400), receiptToken: "rcpt-token-0123456789", uploadToken: null });
    mountApp("/");
    await userEvent.type(await screen.findByLabelText("Secret"), "x");
    await userEvent.click(screen.getByRole("button", { name: "Encrypt and create link" }));
    expect(await screen.findByRole("heading", { name: "Your link is ready" })).toBeTruthy();
    expect(screen.queryByText(/couldn't save the tracking link/)).toBeNull();
    expect(listReceipts()).toHaveLength(1);
  });
});
