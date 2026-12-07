// @vitest-environment jsdom
/**
 * Regression tests for the bug-hunt findings and the DESIGN §4 parity UI. Each block names the
 * finding it pins down; the original probes demonstrated the broken behaviour.
 */
import { act, cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { Component, type ReactNode } from "react";
import { MemoryRouter, Route, Routes } from "../lib/router";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { DEFAULT_POLICY, DEFAULT_UI, type AppConfig, type Receipt, type SecretStatus } from "../api";
import { Layout } from "../components/Layout";
import { ErrorBoundary, NotFoundPage } from "../components/ui";
import { ConfigProvider } from "../config";
import { b64uDecode, b64uEncode } from "../crypto/encoding";
import { generateLinkKey, sealEnvelope, type FilePayload } from "../crypto/envelope";
import { encryptFile, encryptedSize, generateFileNonce } from "../crypto/file";
import { encodeRespondFragment, generateRequestKeyPair, publicKeyFingerprint, requestPublicKeyFromPrivate, sealRequestTexts } from "../crypto/request";
import { setLang } from "../i18n/core";
import { listReceipts } from "../lib/receiptStore";
import { resetStatuses } from "../lib/requestStatus";
import { loadRequest, parseImport, saveRequest, type StoredRequest } from "../lib/requestStore";
import { CreatePage } from "../pages/CreatePage";
import { DashboardPage } from "../pages/DashboardPage";
import { HelpPage } from "../pages/HelpPage";
import { InboxPage } from "../pages/InboxPage";
import { OpenPage } from "../pages/OpenPage";
import { ReceiptPage } from "../pages/ReceiptPage";
import { ReceiptsPage } from "../pages/ReceiptsPage";
import { RequestCreatePage } from "../pages/RequestCreatePage";
import { RespondPage } from "../pages/RespondPage";
import { fakeServer, testConfig, type FakeServer } from "./server";

let srv: FakeServer;
let xhrSends: number;
/** Outcomes for the next XHR uploads, in order; "ok" when the list runs out. */
let xhrPlan: ("fail" | "ok")[];

class PlannedXHR {
  upload: { onprogress: ((e: unknown) => void) | null } = { onprogress: null };
  onerror: (() => void) | null = null;
  onload: (() => void) | null = null;
  status = 204;
  responseText = "";
  open() {}
  setRequestHeader() {}
  getAllResponseHeaders() {
    return "";
  }
  send() {
    xhrSends++;
    const outcome = xhrPlan.shift() ?? "ok";
    setTimeout(() => (outcome === "fail" ? this.onerror?.() : this.onload?.()), 0);
  }
}

const signedIn = (over: Partial<AppConfig> = {}): Partial<AppConfig> => ({
  auth: { enabled: true, loginUrl: "/auth/login", logoutUrl: "/auth/logout", requireForCreate: false },
  user: { email: "me@example.com", emailVerified: true },
  ...over,
});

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
            <Route path="receipt" element={<ReceiptPage />} />
            <Route path="receipts" element={<ReceiptsPage />} />
            <Route path="request" element={<RequestCreatePage />} />
            <Route path="r/:id" element={<RespondPage />} />
            <Route path="inbox/:id" element={<InboxPage />} />
            <Route path="dashboard" element={<DashboardPage />} />
            <Route path="help" element={<HelpPage />} />
            <Route path="*" element={<NotFoundPage />} />
          </Route>
        </Routes>
      </MemoryRouter>
    </ConfigProvider>,
  );
}

beforeEach(() => {
  localStorage.clear();
  sessionStorage.clear();
  resetStatuses();
  srv = fakeServer();
  xhrSends = 0;
  xhrPlan = [];
  vi.stubGlobal("XMLHttpRequest", PlannedXHR);
  (URL as unknown as { createObjectURL: () => string }).createObjectURL = () => "blob:x";
  (URL as unknown as { revokeObjectURL: () => void }).revokeObjectURL = () => {};
});
afterEach(() => {
  cleanup();
  vi.useRealTimers();
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
  document.documentElement.removeAttribute("data-theme");
});

const SID = "sec_ABCDEFGH";
const future = (s = 3600) => new Date(Date.now() + s * 1000).toISOString();
const status = (over: Partial<SecretStatus> = {}): SecretStatus => ({
  id: SID,
  oneTime: true,
  hasFile: false,
  fileSize: 0,
  passwordProtected: false,
  expiresAt: future(),
  ready: true,
  ...over,
});

async function fileSecret(password?: string) {
  const key = generateLinkKey();
  const data = new Blob(["file body"]);
  const meta: FilePayload = { v: 1, type: "file", name: "a.txt", mime: "text/plain", size: data.size, chunkSize: 1 << 20, nonce: generateFileNonce() };
  const { envelope, keys } = await sealEnvelope(meta, key, password);
  const enc = await encryptFile(data, keys.fileKey, meta.nonce);
  const size = encryptedSize(data.size);
  srv.on(`GET /api/secrets/${SID}`, status({ hasFile: true, fileSize: size, passwordProtected: !!password }));
  srv.on(`POST /api/secrets/${SID}/open`, {
    ciphertext: b64uEncode(envelope),
    oneTime: true,
    hasFile: true,
    fileSize: size,
    passwordProtected: !!password,
    downloadUrl: `/api/secrets/${SID}/file`,
    downloadToken: "dl-token",
  });
  return { key, bytes: await enc.arrayBuffer() };
}

/** Text that is actually shown (StableLabel keeps hidden variants in the DOM to reserve width). */
const shown = (text: string | RegExp) => (_: string, el: Element | null) =>
  !!el &&
  !el.closest('[aria-hidden="true"]') &&
  [...el.childNodes].some((n) => n.nodeType === 3) &&
  (typeof text === "string" ? el.textContent === text : text.test(el.textContent ?? ""));

const notFound = () => Response.json({ error: "file not found", code: "not_found" }, { status: 404 });

describe("bug #2: a failed file download can be retried", () => {
  it("offers Retry download when the server sent nothing, and the retry succeeds", async () => {
    const { key, bytes } = await fileSecret();
    let gets = 0;
    srv.on(`GET /api/secrets/${SID}/file`, () => (++gets === 1 ? notFound() : new Response(bytes)));
    mountApp(`/s/${SID}#${b64uEncode(key)}`);
    await userEvent.click(await screen.findByRole("button", { name: "Reveal and download" }));
    expect(await screen.findByText(/Nothing was lost: try the download again/)).toBeTruthy();
    await userEvent.click(screen.getByRole("button", { name: "Retry download" }));
    expect(await screen.findByRole("heading", { name: "Your file is ready" })).toBeTruthy();
    expect(gets).toBe(2);
    expect(srv.count(`POST /api/secrets/${SID}/open`)).toBe(1);
  });

  it("explains that a one-time file is gone when the retry also finds nothing", async () => {
    const { key } = await fileSecret();
    srv.on(`GET /api/secrets/${SID}/file`, notFound);
    mountApp(`/s/${SID}#${b64uEncode(key)}`);
    await userEvent.click(await screen.findByRole("button", { name: "Reveal and download" }));
    await userEvent.click(await screen.findByRole("button", { name: "Retry download" }));
    expect(await screen.findByText(/one-time file and it has been removed/)).toBeTruthy();
    expect(screen.queryByRole("button", { name: "Retry download" })).toBeNull();
  });
});

describe("bug #3: the locked state can't be submitted twice", () => {
  it("disables Try again while checking and downloads the one-time file once", async () => {
    const { key, bytes } = await fileSecret("pw");
    let gets = 0;
    srv.on(`GET /api/secrets/${SID}/file`, () => (++gets > 1 ? notFound() : new Response(bytes)));
    mountApp(`/s/${SID}#${b64uEncode(key)}`);
    await userEvent.type(await screen.findByLabelText("Password"), "wrong");
    await userEvent.click(screen.getByRole("button", { name: "Reveal and download" }));
    expect(await screen.findByText(/password isn't right/)).toBeTruthy();
    await userEvent.clear(screen.getByLabelText("Password"));
    await userEvent.type(screen.getByLabelText("Password"), "pw");
    const btn = screen.getByRole("button", { name: "Try again" }) as HTMLButtonElement;
    fireEvent.submit(btn.closest("form")!);
    expect(btn.disabled).toBe(true);
    fireEvent.submit(btn.closest("form")!);
    expect(await screen.findByRole("heading", { name: "Your file is ready" }, { timeout: 20_000 })).toBeTruthy();
    expect(gets).toBe(1);
    expect(srv.count(`POST /api/secrets/${SID}/open`)).toBe(1);
  }, 30_000);
});

async function pickFile(name = "db.txt") {
  await userEvent.click(await screen.findByRole("tab", { name: "File" }));
  const input = document.querySelector('input[type="file"]') as HTMLInputElement;
  await userEvent.upload(input, new File(["hello world"], name, { type: "text/plain" }));
}

describe("bug #1: an interrupted upload is retried without a new secret", () => {
  it("RespondPage re-PUTs with the same upload token", async () => {
    const ID = "req_ABCDEFGH";
    const kp = await generateRequestKeyPair();
    const fp = await publicKeyFingerprint(kp.publicKey);
    const sealed = await sealRequestTexts("the file, please", "");
    srv.on(`GET /api/requests/${ID}`, { id: ID, label: sealed.label, publicKey: b64uEncode(kp.publicKey), expiresAt: future(86400), status: "open", requestedBy: "a@b.c" });
    srv.on(`POST /api/requests/${ID}/response`, () => Response.json({ secretId: "resp_1234567", uploadToken: "upload-token-xyz" }, { status: 201 }));
    xhrPlan = ["fail"];
    mountApp(`/r/${ID}#${encodeRespondFragment(fp, sealed.labelKey)}`);
    await pickFile();
    await userEvent.click(screen.getByRole("button", { name: "Encrypt and send" }));
    await userEvent.click(await screen.findByRole("button", { name: "Retry upload" }));
    expect(await screen.findByRole("heading", { name: /sent/i })).toBeTruthy();
    expect(srv.count(`POST /api/requests/${ID}/response`)).toBe(1);
    expect(xhrSends).toBe(2);
  });

  it("CreatePage re-PUTs, keeps the link, and doesn't create a ghost secret", async () => {
    srv.on("POST /api/secrets", { id: SID, expiresAt: future(86400), receiptToken: "rcpt-token-0123456789", uploadToken: "upl" });
    xhrPlan = ["fail", "fail"];
    mountApp("/");
    await pickFile();
    await userEvent.click(screen.getByRole("button", { name: "Encrypt and create link" }));
    await userEvent.click(await screen.findByRole("button", { name: "Retry upload" }));
    await userEvent.click(await screen.findByRole("button", { name: "Retry upload" }));
    expect(await screen.findByRole("heading", { name: "Your link is ready" })).toBeTruthy();
    expect(srv.count("POST /api/secrets")).toBe(1);
    expect(xhrSends).toBe(3);
  });

  it("CreatePage 'Start over' deletes the half-created secret with its upload token", async () => {
    srv.on("POST /api/secrets", { id: SID, expiresAt: future(86400), receiptToken: "rcpt-token-0123456789", uploadToken: "upl" });
    srv.on(`DELETE /api/secrets/${SID}`, () => new Response(null, { status: 204 }));
    xhrPlan = ["fail"];
    mountApp("/");
    await pickFile();
    await userEvent.click(screen.getByRole("button", { name: "Encrypt and create link" }));
    await userEvent.click(await screen.findByRole("button", { name: "Start over" }));
    await waitFor(() => expect(srv.count(`DELETE /api/secrets/${SID}`)).toBe(1));
    const del = srv.calls.find((c) => c.method === "DELETE" && c.url === `/api/secrets/${SID}`)!;
    expect(new Headers(del.headers).get("X-Upload-Token")).toBe("upl");
    expect(srv.count("DELETE /api/receipts")).toBe(0);
    expect(screen.getByRole("button", { name: "Encrypt and create link" })).toBeTruthy();
  });

  it("CreatePage 'Start over' deletes the half-created secret without read receipts", async () => {
    srv.on("POST /api/secrets", { id: SID, expiresAt: future(86400), receiptToken: null, uploadToken: "upl" });
    srv.on(`DELETE /api/secrets/${SID}`, () => new Response(null, { status: 204 }));
    xhrPlan = ["fail"];
    mountApp("/");
    await pickFile();
    await userEvent.click(screen.getByRole("button", { name: "Encrypt and create link" }));
    await userEvent.click(await screen.findByRole("button", { name: "Start over" }));
    await waitFor(() => expect(srv.count(`DELETE /api/secrets/${SID}`)).toBe(1));
  });

  it("CreatePage 'Start over' falls back to the receipt on servers without the endpoint", async () => {
    srv.on("POST /api/secrets", { id: SID, expiresAt: future(86400), receiptToken: "rcpt-token-0123456789", uploadToken: "upl" });
    srv.on("DELETE /api/receipts", () => new Response(null, { status: 204 }));
    xhrPlan = ["fail"];
    mountApp("/");
    await pickFile();
    await userEvent.click(screen.getByRole("button", { name: "Encrypt and create link" }));
    await userEvent.click(await screen.findByRole("button", { name: "Start over" }));
    await waitFor(() => expect(srv.count("DELETE /api/receipts")).toBe(1));
  });

  async function fileReplyThatFails(deleteStatus = 204) {
    const ID = "req_ABCDEFGH";
    const kp = await generateRequestKeyPair();
    const fp = await publicKeyFingerprint(kp.publicKey);
    const sealed = await sealRequestTexts("the file, please", "");
    srv.on(`GET /api/requests/${ID}`, { id: ID, label: sealed.label, publicKey: b64uEncode(kp.publicKey), expiresAt: future(86400), status: "open", requestedBy: "a@b.c" });
    let n = 0;
    srv.on(`POST /api/requests/${ID}/response`, () => Response.json({ secretId: `resp_123456${n++}`, uploadToken: `upl-${n}` }, { status: 201 }));
    srv.on("DELETE /api/secrets/resp_1234560", () =>
      deleteStatus === 204 ? new Response(null, { status: 204 }) : Response.json({ error: "x", code: "internal" }, { status: deleteStatus }),
    );
    xhrPlan = ["fail"];
    const view = mountApp(`/r/${ID}#${encodeRespondFragment(fp, sealed.labelKey)}`);
    await pickFile();
    await userEvent.click(screen.getByRole("button", { name: "Encrypt and send" }));
    await screen.findByRole("button", { name: "Retry upload" });
    return { ID, view };
  }

  it("RespondPage 'Start over' withdraws the unfinished reply with its upload token; a new one can be sent", async () => {
    const { ID } = await fileReplyThatFails();
    await userEvent.click(screen.getByRole("button", { name: "Start over" }));
    await waitFor(() => expect(srv.count("DELETE /api/secrets/resp_1234560")).toBe(1));
    const del = srv.calls.find((c) => c.method === "DELETE")!;
    expect(del.headers.get("X-Upload-Token")).toBe("upl-1");
    // The form is usable again and sending makes a new reply (the request was reopened).
    const send = await screen.findByRole("button", { name: "Encrypt and send" });
    expect(screen.queryByRole("button", { name: "Retry upload" })).toBeNull();
    xhrPlan = ["ok"];
    await userEvent.click(send);
    expect(await screen.findByRole("heading", { name: "Sent" })).toBeTruthy();
    expect(srv.count(`POST /api/requests/${ID}/response`)).toBe(2);
  });

  it("RespondPage keeps the reply (Retry stays) when withdrawing it fails, and says why", async () => {
    await fileReplyThatFails(500);
    await userEvent.click(screen.getByRole("button", { name: "Start over" }));
    expect(await screen.findByText(/Something went wrong on the server/)).toBeTruthy();
    expect(screen.getByRole("button", { name: "Retry upload" })).toBeTruthy();
  });

  it("RespondPage: leaving the page with an unfinished file reply withdraws it", async () => {
    const { view } = await fileReplyThatFails();
    expect(srv.count("DELETE /api/secrets/resp_1234560")).toBe(0);
    view.unmount();
    await waitFor(() => expect(srv.count("DELETE /api/secrets/resp_1234560")).toBe(1));
  });
});

const myReceipt = (over: Partial<Receipt> = {}): Receipt => ({
  id: "r1",
  secretId: "sec_AAAAAAAA",
  createdAt: new Date().toISOString(),
  expiresAt: future(),
  oneTime: true,
  hasFile: false,
  status: "pending",
  views: 0,
  firstViewedAt: null,
  lastViewedAt: null,
  ...over,
});

describe("bug #4 / #10: dashboard errors and focus", () => {
  it("shows a failed delete inline, keeps the list, and moves focus to the confirm button", async () => {
    srv.on("GET /api/me/secrets", { items: [myReceipt()] });
    srv.on("GET /api/me/requests", { items: [] });
    srv.on("DELETE /api/me/secrets/sec_AAAAAAAA", () => Response.json({ error: "database is locked", code: "internal" }, { status: 500 }));
    mountApp("/dashboard", signedIn());
    const del = await screen.findByRole("button", { name: "Delete" });
    del.focus();
    await userEvent.keyboard("{Enter}");
    expect(document.activeElement).toBe(screen.getByRole("button", { name: "Delete now" }));
    await userEvent.keyboard("{Enter}");
    expect(await screen.findByText(/Something went wrong on the server/)).toBeTruthy();
    await waitFor(() => expect(srv.count("GET /api/me/secrets")).toBe(2));
    expect(screen.getByText(/Something went wrong on the server/)).toBeTruthy();
    expect(screen.getByRole("button", { name: "Delete" })).toBeTruthy();
  });

  it("Keep returns focus to the trigger", async () => {
    srv.on("GET /api/me/secrets", { items: [myReceipt()] });
    srv.on("GET /api/me/requests", { items: [] });
    mountApp("/dashboard", signedIn());
    await userEvent.click(await screen.findByRole("button", { name: "Delete" }));
    await userEvent.click(screen.getByRole("button", { name: "Keep" }));
    expect(document.activeElement).toBe(screen.getByRole("button", { name: "Delete" }));
  });

  it("replaces the spinner with an error and a retry when the first load fails", async () => {
    let n = 0;
    srv.on("GET /api/me/secrets", () => (++n === 1 ? Response.json({ error: "db down", code: "internal" }, { status: 500 }) : Response.json({ items: [] })));
    srv.on("GET /api/me/requests", { items: [] });
    mountApp("/dashboard", signedIn());
    expect(await screen.findByText(/Something went wrong on the server/)).toBeTruthy();
    expect(screen.queryByText("Loading secrets")).toBeNull();
    await userEvent.click(screen.getByRole("button", { name: "Try again" }));
    expect(await screen.findByText("You haven't shared anything yet.")).toBeTruthy();
  });
});

describe("bug #5: a request whose key couldn't be stored", () => {
  beforeEach(() => {
    srv.on("POST /api/requests", { id: "req_ZZZZZZZZ", expiresAt: future(86400), manageToken: "manage-token-0123456789" });
  });
  const refuseStorage = () =>
    vi.spyOn(Storage.prototype, "setItem").mockImplementation(() => {
      throw new DOMException("full", "QuotaExceededError");
    });

  it("withholds the link until the key is exported", async () => {
    mountApp("/request");
    await userEvent.type(await screen.findByLabelText("What do you need?"), "db pw");
    refuseStorage();
    await userEvent.click(screen.getByRole("button", { name: "Create request link" }));
    expect(await screen.findByRole("heading", { name: "Save the key first" })).toBeTruthy();
    expect(screen.queryByLabelText("Link to send")).toBeNull();
    expect(JSON.parse((screen.getByLabelText("Export data") as HTMLTextAreaElement).value).id).toBe("req_ZZZZZZZZ");
    await userEvent.click(screen.getByRole("button", { name: /I've saved the export/ }));
    expect((screen.getByLabelText("Link to send") as HTMLInputElement).value).toContain("/r/req_ZZZZZZZZ#");
    expect(screen.queryByRole("link", { name: "Open inbox" })).toBeNull();
  });

  it("can cancel the request instead", async () => {
    srv.on("DELETE /api/requests/req_ZZZZZZZZ", () => new Response(null, { status: 204 }));
    mountApp("/request");
    await userEvent.type(await screen.findByLabelText("What do you need?"), "db pw");
    refuseStorage();
    await userEvent.click(screen.getByRole("button", { name: "Create request link" }));
    await userEvent.click(await screen.findByRole("button", { name: "Cancel the request" }));
    expect(await screen.findByRole("heading", { name: "Request cancelled" })).toBeTruthy();
    expect(srv.count("DELETE /api/requests/req_ZZZZZZZZ")).toBe(1);
  });
});

describe("bug #6: the skip link never touches the fragment", () => {
  it("focuses main without changing the URL hash or the stored key", async () => {
    const key = b64uEncode(generateLinkKey());
    srv.on(`GET /api/secrets/${SID}`, status());
    mountApp(`/s/${SID}#${key}`);
    await screen.findByRole("button", { name: "Reveal secret" });
    const stored = sessionStorage.getItem(`hush:frag:/s/${SID}`);
    expect(stored).toBe(key);
    await userEvent.click(screen.getByRole("link", { name: "Skip to content" }));
    expect(document.activeElement?.id).toBe("main");
    expect(window.location.hash).toBe("");
    expect(sessionStorage.getItem(`hush:frag:/s/${SID}`)).toBe(key);
  });

  it("a stray #main after a reload doesn't replace the stored key", async () => {
    const key = b64uEncode(generateLinkKey());
    sessionStorage.setItem(`hush:frag:/s/${SID}`, key);
    srv.on(`GET /api/secrets/${SID}`, status());
    mountApp(`/s/${SID}#main`);
    await screen.findByRole("button", { name: "Reveal secret" });
    expect(screen.queryByLabelText("Decryption key")).toBeNull();
    expect(screen.queryByText(/looks incomplete/)).toBeNull();
    expect(sessionStorage.getItem(`hush:frag:/s/${SID}`)).toBe(key);
  });
});

async function storedReq(id: string, over: Partial<StoredRequest> = {}): Promise<StoredRequest> {
  const kp = await generateRequestKeyPair();
  const rec: StoredRequest = {
    v: 2,
    id,
    privateKey: b64uEncode(kp.ecPrivateKeyPkcs8),
    pqSeed: b64uEncode(kp.pqSeed),
    publicKey: b64uEncode(kp.publicKey),
    manageToken: "manage-token-0123456789",
    labelKey: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
    label: "x",
    createdAt: new Date().toISOString(),
    expiresAt: future(86400),
    ...over,
  };
  saveRequest(rec);
  return rec;
}

describe("bug #7: the inbox stops polling once the request is gone", () => {
  it("makes no more lookups after a 404", async () => {
    await storedReq("req_POLLPOLL");
    let n = 0;
    srv.on("GET /api/requests/req_POLLPOLL/response", () =>
      ++n <= 2
        ? Response.json({ status: "open", secretId: null, ephemeralPublicKey: null, fulfilledAt: null })
        : Response.json({ error: "gone", code: "not_found" }, { status: 404 }),
    );
    vi.useFakeTimers({ shouldAdvanceTime: true });
    mountApp("/inbox/req_POLLPOLL");
    await screen.findByText("No reply yet");
    for (let i = 0; i < 6; i++) await act(async () => void (await vi.advanceTimersByTimeAsync(15_000)));
    expect(screen.getByText("This request is gone")).toBeTruthy();
    const before = n;
    for (let i = 0; i < 6; i++) await act(async () => void (await vi.advanceTimersByTimeAsync(15_000)));
    expect(n).toBe(before);
  });
});

describe("bug #8: expiry shown == expiry sent", () => {
  it("snaps a non-preset default to the nearest preset when custom expiry is off", async () => {
    let sent: { expiresIn: number } | undefined;
    srv.on("POST /api/secrets", ({ body }) => {
      sent = body as { expiresIn: number };
      return Response.json({ id: SID, expiresAt: future(), receiptToken: null, uploadToken: null });
    });
    mountApp("/", {
      limits: { maxSecretBytes: 1 << 20, maxFileBytes: 100 << 20, expiries: [3600, 604800], defaultExpiry: 86400, maxExpiry: 30 * 86400, allowCustomExpiry: false },
    });
    const sel = (await screen.findByLabelText("Delete after")) as HTMLSelectElement;
    await waitFor(() => expect(sel.value).toBe("3600"));
    await userEvent.type(screen.getByLabelText("Secret"), "hi");
    await userEvent.click(screen.getByRole("button", { name: "Encrypt and create link" }));
    await waitFor(() => expect(sent?.expiresIn).toBe(3600));
  });
});

describe("bug #9: bad dates and render errors", () => {
  it("import rejects records with unparseable dates", async () => {
    const kp = await generateRequestKeyPair();
    const text = JSON.stringify({ v: 2, id: "req_BADDATE1", privateKey: b64uEncode(kp.ecPrivateKeyPkcs8), pqSeed: b64uEncode(kp.pqSeed), publicKey: b64uEncode(kp.publicKey), manageToken: "manage-token-0123456789", labelKey: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", label: "x", createdAt: "2026-12-05 10:00", expiresAt: "next week" });
    expect(() => parseImport(text)).toThrow();
  });

  it("the error boundary shows a way back instead of a blank page", () => {
    vi.spyOn(console, "error").mockImplementation(() => {});
    vi.spyOn(console, "warn").mockImplementation(() => {});
    class Boom extends Component<{ children?: ReactNode }> {
      render(): ReactNode {
        throw new Error("boom");
      }
    }
    render(
      <ErrorBoundary>
        <Boom />
      </ErrorBoundary>,
    );
    expect(screen.getByRole("heading", { name: /Something went wrong/ })).toBeTruthy();
    expect(screen.getByRole("button", { name: "Reload" })).toBeTruthy();
    expect(screen.getByRole("link", { name: "Go to the start page" })).toBeTruthy();
  });
});

const RTOKEN = "rcpt-token-0123456789";

describe("bug #11: receipt page actions", () => {
  it("shows a failed delete inline and keeps the receipt", async () => {
    srv.on("GET /api/receipts", myReceipt());
    srv.on("DELETE /api/receipts", () => Response.json({ error: "database is locked", code: "internal" }, { status: 500 }));
    mountApp(`/receipt#${RTOKEN}`);
    await userEvent.click(await screen.findByRole("button", { name: "Delete secret now" }));
    expect(document.activeElement).toBe(screen.getByRole("button", { name: "Delete secret" }));
    await userEvent.click(screen.getByRole("button", { name: "Delete secret" }));
    expect(await screen.findByText(/Something went wrong on the server/)).toBeTruthy();
    expect(within(document.querySelector<HTMLElement>(".panel-head")!).getByText(shown("Not opened yet"))).toBeTruthy();
  });

  it("reloads on 409 instead of showing an error", async () => {
    let n = 0;
    srv.on("GET /api/receipts", () => Response.json(++n === 1 ? myReceipt() : myReceipt({ status: "burned", views: 1, firstViewedAt: new Date().toISOString() })));
    srv.on("DELETE /api/receipts", () => Response.json({ error: "already opened", code: "conflict" }, { status: 409 }));
    mountApp(`/receipt#${RTOKEN}`);
    await userEvent.click(await screen.findByRole("button", { name: "Delete secret now" }));
    await userEvent.click(screen.getByRole("button", { name: "Delete secret" }));
    expect(await screen.findByText(shown("Opened and destroyed"))).toBeTruthy();
    expect(screen.queryByText("already opened")).toBeNull();
  });

  it("shows who opened a restricted secret and how", async () => {
    srv.on("GET /api/receipts", myReceipt({ status: "burned", views: 1, firstViewedAt: new Date().toISOString(), viewerEmail: "bob@example.com", accessMethod: "email_code" }));
    mountApp(`/receipt#${RTOKEN}`);
    expect(await screen.findByText(/By bob@example.com \(verified by an emailed code\)/)).toBeTruthy();
  });
});

describe("parity: policy on the create form (§4.2)", () => {
  it("forceExpiry, forceOneTime and forceGeneratedKey are enforced and shown", async () => {
    let sent: Record<string, unknown> | undefined;
    srv.on("POST /api/secrets", ({ body }) => {
      sent = body as Record<string, unknown>;
      return Response.json({ id: SID, expiresAt: future(), receiptToken: null, uploadToken: null });
    });
    mountApp("/", { policy: { ...DEFAULT_POLICY, forceExpiry: 7200, forceOneTime: true, forceGeneratedKey: true, defaultOneTime: false } });
    expect(await screen.findByText(/2 hours/)).toBeTruthy();
    expect(screen.queryByRole("combobox", { name: "Delete after" })).toBeNull();
    const oneTime = screen.getByRole("switch", { name: "Delete after the first view" }) as HTMLInputElement;
    expect(oneTime.checked).toBe(true);
    expect(oneTime.disabled).toBe(true);
    expect(screen.queryByRole("switch", { name: "Require a password" })).toBeNull();
    await userEvent.type(screen.getByLabelText("Secret"), "hi");
    await userEvent.click(screen.getByRole("button", { name: "Encrypt and create link" }));
    await waitFor(() => expect(sent).toMatchObject({ expiresIn: 7200, oneTime: true, passwordProtected: false }));
  });

  it("minExpiry hides shorter presets; defaultOneTime=false starts unchecked; read receipt follows defaultReadReceipt", async () => {
    let sent: Record<string, unknown> | undefined;
    srv.on("POST /api/secrets", ({ body }) => {
      sent = body as Record<string, unknown>;
      return Response.json({ id: SID, expiresAt: future(), receiptToken: null, uploadToken: null });
    });
    mountApp("/", { policy: { ...DEFAULT_POLICY, minExpiry: 86400, defaultOneTime: false, defaultReadReceipt: false } });
    const sel = (await screen.findByLabelText("Delete after")) as HTMLSelectElement;
    const values = [...sel.options].map((o) => o.value).filter((v) => /^\d+$/.test(v));
    expect(values).not.toContain("3600");
    expect((screen.getByRole("switch", { name: "Delete after the first view" }) as HTMLInputElement).checked).toBe(false);
    expect((screen.getByRole("switch", { name: "Read receipt" }) as HTMLInputElement).checked).toBe(false);
    await userEvent.type(screen.getByLabelText("Secret"), "hi");
    await userEvent.click(screen.getByRole("button", { name: "Encrypt and create link" }));
    await waitFor(() => expect(sent).toMatchObject({ oneTime: false, receipt: false }));
  });

  it("disableOneClickLink shows the link and key separately only, on linksUrl", async () => {
    srv.on("POST /api/secrets", { id: SID, expiresAt: future(), receiptToken: null, uploadToken: null });
    mountApp("/", { linksUrl: "https://links.example.com/", policy: { ...DEFAULT_POLICY, disableOneClickLink: true } });
    expect(await screen.findByLabelText("Secret")).toBeTruthy();
    expect(screen.queryByRole("switch", { name: "Send the key separately" })).toBeNull();
    await userEvent.type(screen.getByLabelText("Secret"), "hi");
    await userEvent.click(screen.getByRole("button", { name: "Encrypt and create link" }));
    const link = (await screen.findByLabelText("Link")) as HTMLInputElement;
    expect(link.value).toBe(`https://links.example.com/s/${SID}`);
    expect((screen.getByLabelText("Decryption key") as HTMLInputElement).value).toMatch(/^[A-Za-z0-9_-]{43}$/);
  });
});

describe("parity: restricted, sign-in and notify on create (§4.4, §4.6)", () => {
  it("sends recipient (not requireAuth) and notify with a label", async () => {
    let sent: Record<string, unknown> | undefined;
    srv.on("POST /api/secrets", ({ body }) => {
      sent = body as Record<string, unknown>;
      return Response.json({ id: SID, expiresAt: future(), receiptToken: RTOKEN, uploadToken: null, restricted: true });
    });
    mountApp("/", signedIn({ features: { files: true, requests: true, receipts: true, readOnly: false, restrictedRecipients: true, notifications: true } }));
    await userEvent.type(await screen.findByLabelText("Secret"), "hi");
    await userEvent.click(screen.getByRole("switch", { name: "Require sign-in to open" }));
    await userEvent.type(screen.getByLabelText(/Restrict to recipient/), "bob@example.com");
    expect(screen.queryByRole("switch", { name: "Require sign-in to open" })).toBeNull();
    await userEvent.click(screen.getByRole("switch", { name: "Email me when it's opened" }));
    await userEvent.type(screen.getByLabelText(/Label for the email/), "staging db");
    await userEvent.click(screen.getByRole("button", { name: "Encrypt and create link" }));
    expect(await screen.findByText(/Only/)).toBeTruthy();
    expect(sent).toMatchObject({ recipient: "bob@example.com", notify: true, notifyLabel: "staging db", receipt: true });
    expect(sent).not.toHaveProperty("requireAuth");
    // Stored for /receipts (§4.8): the token, not the secret's ID.
    expect(listReceipts().map((r) => r.token)).toEqual([RTOKEN]);
    expect(JSON.stringify({ ...localStorage })).not.toContain(SID);
  });

  it("revokes and refuses when the server didn't restrict the secret", async () => {
    srv.on("POST /api/secrets", { id: SID, expiresAt: future(), receiptToken: RTOKEN, uploadToken: null, restricted: false });
    srv.on("DELETE /api/receipts", () => new Response(null, { status: 204 }));
    mountApp("/", signedIn({ features: { files: true, requests: true, receipts: true, readOnly: false, restrictedRecipients: true } }));
    await userEvent.type(await screen.findByLabelText("Secret"), "hi");
    await userEvent.type(screen.getByLabelText(/Restrict to recipient/), "bob@example.com");
    await userEvent.click(screen.getByRole("button", { name: "Encrypt and create link" }));
    expect(await screen.findByText(/didn't restrict this secret/)).toBeTruthy();
    expect(srv.count("DELETE /api/receipts")).toBe(1);
    expect(screen.queryByRole("heading", { name: "Your link is ready" })).toBeNull();
  });

  it("without a receipt, an unrestricted file secret is deleted with its upload token (never uploaded)", async () => {
    srv.on("POST /api/secrets", { id: SID, expiresAt: future(), receiptToken: null, uploadToken: "upl", restricted: false });
    srv.on(`DELETE /api/secrets/${SID}`, () => new Response(null, { status: 204 }));
    mountApp("/", signedIn({ features: { files: true, requests: true, receipts: false, readOnly: false, restrictedRecipients: true } }));
    await pickFile();
    await userEvent.type(screen.getByLabelText(/Restrict to recipient/), "bob@example.com");
    await userEvent.click(screen.getByRole("button", { name: "Encrypt and create link" }));
    expect(await screen.findByText(/didn't restrict this secret/)).toBeTruthy();
    expect(srv.count(`DELETE /api/secrets/${SID}`)).toBe(1);
    const del = srv.calls.find((c) => c.method === "DELETE")!;
    expect(del.headers.get("X-Upload-Token")).toBe("upl");
    expect(xhrSends).toBe(0);
  });

  it("hides notify unless the email is verified, and sends requireAuth when chosen", async () => {
    let sent: Record<string, unknown> | undefined;
    srv.on("POST /api/secrets", ({ body }) => {
      sent = body as Record<string, unknown>;
      return Response.json({ id: SID, expiresAt: future(), receiptToken: null, uploadToken: null });
    });
    mountApp("/", signedIn({ user: { email: "me@example.com", emailVerified: false }, features: { files: true, requests: true, receipts: true, readOnly: false, notifications: true } }));
    await userEvent.type(await screen.findByLabelText("Secret"), "hi");
    expect(screen.queryByRole("switch", { name: "Email me when it's opened" })).toBeNull();
    await userEvent.click(screen.getByRole("switch", { name: "Require sign-in to open" }));
    await userEvent.click(screen.getByRole("button", { name: "Encrypt and create link" }));
    await waitFor(() => expect(sent).toMatchObject({ requireAuth: true }));
  });
});

describe("parity: opening restricted and sign-in-only secrets (§4.5)", () => {
  const key = () => b64uEncode(generateLinkKey());

  it("asks a signed-out visitor to sign in, returning to this page, without opening anything", async () => {
    srv.on(`GET /api/secrets/${SID}`, status({ requireAuth: true }));
    mountApp(`/s/${SID}#${key()}`, { auth: { enabled: true, loginUrl: "/auth/login", logoutUrl: "/auth/logout", requireForCreate: false } });
    expect(await screen.findByRole("heading", { name: "Sign in to open this secret" })).toBeTruthy();
    const signIn = screen.getAllByRole("link", { name: "Sign in" }).find((a) => a.classList.contains("btn"))!;
    expect(signIn.getAttribute("href")).toBe(`/auth/login?next=${encodeURIComponent(`/s/${SID}`)}`);
    expect(srv.count(`POST /api/secrets/${SID}/open`)).toBe(0);
  });

  it("tells a different signed-in user it's for someone else and offers sign-out", async () => {
    srv.on(`GET /api/secrets/${SID}`, status({ restricted: true }));
    srv.on(`POST /api/secrets/${SID}/open`, () => Response.json({ error: "not for you", code: "not_recipient" }, { status: 403 }));
    mountApp(`/s/${SID}#${key()}`, signedIn());
    await userEvent.click(await screen.findByRole("button", { name: "Reveal secret" }));
    expect(await screen.findByRole("heading", { name: "This secret is for someone else" })).toBeTruthy();
    expect(screen.getByRole("button", { name: "Sign out and use another account" })).toBeTruthy();
  });

  for (const [redirect, how] of [
    ["/", "loads this page again"],
    ["https://idp.example/end?client_id=x", "follows the identity provider's sign-out page"],
  ] as const) {
    it(`sign out to switch accounts ${how}`, async () => {
      srv.on(`GET /api/secrets/${SID}`, status({ restricted: true }));
      srv.on(`POST /api/secrets/${SID}/open`, () => Response.json({ error: "not for you", code: "not_recipient" }, { status: 403 }));
      srv.on("POST /auth/logout", { redirect });
      mountApp(`/s/${SID}#${key()}`, signedIn());
      await userEvent.click(await screen.findByRole("button", { name: "Reveal secret" }));
      const assign = vi.fn();
      const reload = vi.fn();
      vi.stubGlobal("location", { ...window.location, assign, reload, pathname: `/s/${SID}`, hash: "", search: "" });
      await userEvent.click(await screen.findByRole("button", { name: "Sign out and use another account" }));
      if (redirect === "/") {
        await waitFor(() => expect(reload).toHaveBeenCalledOnce());
        expect(assign).not.toHaveBeenCalled();
      } else {
        await waitFor(() => expect(assign).toHaveBeenCalledExactlyOnceWith(redirect));
        expect(reload).not.toHaveBeenCalled();
      }
    });
  }

  it("opens with an emailed code", async () => {
    const k = generateLinkKey();
    const { envelope } = await sealEnvelope({ v: 1, type: "text", text: "s3cret" }, k);
    srv.on(`GET /api/secrets/${SID}`, status({ restricted: true }));
    srv.on(`POST /api/secrets/${SID}/code`, () => new Response(null, { status: 202 }));
    let verifies = 0;
    srv.on(`POST /api/secrets/${SID}/code/verify`, ({ body }) =>
      ++verifies === 1 || (body as { code: string }).code !== "123456"
        ? Response.json({ error: "invalid", code: "invalid_code" }, { status: 403 })
        : new Response(null, { status: 204 }),
    );
    srv.on(`POST /api/secrets/${SID}/open`, { ciphertext: b64uEncode(envelope), oneTime: true, hasFile: false, fileSize: 0, passwordProtected: false, downloadUrl: null, downloadToken: null });
    mountApp(`/s/${SID}#${b64uEncode(k)}`, {
      auth: { enabled: true, loginUrl: "/auth/login", logoutUrl: "/auth/logout", requireForCreate: false },
      features: { files: true, requests: true, receipts: true, readOnly: false, restrictedRecipients: true, emailCodes: true },
    });
    expect(await screen.findByRole("heading", { name: "This secret is for a specific person" })).toBeTruthy();
    await userEvent.click(screen.getByText("No account here? Get a code by email"));
    const email = screen.getByLabelText("Your email address") as HTMLInputElement;
    expect(email.type).toBe("email");
    expect(email.autocomplete).toBe("email");
    await userEvent.type(email, "bob@example.com");
    await userEvent.click(screen.getByRole("button", { name: "Email me a code" }));
    const code = (await screen.findByLabelText("Code from the email")) as HTMLInputElement;
    expect(code.inputMode).toBe("numeric");
    expect(code.autocomplete).toBe("one-time-code");
    await userEvent.type(code, "12a3456");
    expect(code.value).toBe("123456");
    await userEvent.click(screen.getByRole("button", { name: "Open with code" }));
    expect(await screen.findByText(/isn't right or has expired/)).toBeTruthy();
    await userEvent.click(screen.getByRole("button", { name: "Open with code" }));
    expect(await screen.findByText("s3cret")).toBeTruthy();
    expect(srv.calls.find((c) => c.url.endsWith("/code"))!.body).toEqual({ email: "bob@example.com" });
  });
});

describe("parity: shell, help, theme, receipts list (§4.2, §4.8, §4.10)", () => {
  it("hides the app name but keeps it as the brand link's name, and shows legal links", async () => {
    mountApp("/help", { ui: { ...DEFAULT_UI, hideAppName: true, privacyNoticeUrl: "https://ex.com/privacy", imprintUrl: "https://ex.com/imprint" } });
    expect(await screen.findByRole("heading", { name: "How Hush works" })).toBeTruthy();
    expect(screen.getByRole("link", { name: "Hush" }).querySelector(".brand-name")).toBeNull();
    expect(screen.getByRole("link", { name: "Privacy notice" }).getAttribute("href")).toBe("https://ex.com/privacy");
    expect(screen.getByRole("link", { name: "Imprint" }).getAttribute("href")).toBe("https://ex.com/imprint");
    expect(screen.getByRole("link", { name: "Help" })).toBeTruthy();
  });

  it("persists the theme choice and hides the switcher when disabled", async () => {
    const { unmount } = mountApp("/help");
    await userEvent.selectOptions(await screen.findByLabelText("Color theme"), "dark");
    expect(document.documentElement.dataset.theme).toBe("dark");
    expect(localStorage.getItem("hush:theme")).toBe("dark");
    unmount();
    mountApp("/help", { ui: { ...DEFAULT_UI, themeSwitcher: false, helpPage: false } });
    await screen.findByRole("heading", { name: "How Hush works" });
    expect(screen.queryByLabelText("Color theme")).toBeNull();
    expect(screen.queryByRole("link", { name: "Help" })).toBeNull();
  });

  // Stored by an earlier version (v1, keyed by the secret's ID): moved to v2 on the first read.
  it("lists stored receipts with live status, forgets, and clears finished ones", async () => {
    const base = { v: 1 as const, createdAt: new Date().toISOString(), expiresAt: future(), oneTime: true, hasFile: false };
    localStorage.setItem("hush:receipt:sec_LIVE0001", JSON.stringify({ ...base, secretId: "sec_LIVE0001", token: "token-live-000000001" }));
    localStorage.setItem("hush:receipt:sec_DONE0001", JSON.stringify({ ...base, secretId: "sec_DONE0001", token: "token-done-000000001", hasFile: true }));
    srv.on("GET /api/receipts", ({ headers }) =>
      Response.json(headers.get("X-Receipt-Token") === "token-live-000000001" ? myReceipt() : myReceipt({ status: "burned", hasFile: true })),
    );
    mountApp("/receipts");
    const rows = await screen.findAllByRole("listitem");
    expect(rows).toHaveLength(2);
    expect(await screen.findByText(shown("Opened and destroyed"))).toBeTruthy();
    expect(screen.getAllByRole("link", { name: "Open tracking page" }).map((a) => a.getAttribute("href")).sort()).toEqual([
      "/receipt#token-done-000000001",
      "/receipt#token-live-000000001",
    ]);
    await userEvent.click(screen.getByRole("button", { name: "Clear finished" }));
    expect(listReceipts().map((r) => r.token)).toEqual(["token-live-000000001"]);
    expect(Object.keys(localStorage).filter((k) => k.startsWith("hush:receipt:"))).toEqual([`hush:receipt:${listReceipts()[0]!.id}`]);
    expect(JSON.stringify({ ...localStorage })).not.toMatch(/sec_(LIVE|DONE)0001/);
    const live = screen.getByRole("listitem");
    await userEvent.click(within(live).getByRole("button", { name: "Forget" }));
    await userEvent.click(within(live).getByRole("button", { name: "Forget receipt" }));
    expect(listReceipts()).toEqual([]);
  });

  it("logout follows the server's redirect", async () => {
    const assign = vi.fn();
    vi.stubGlobal("location", { ...window.location, assign, pathname: "/help", hash: "", search: "" });
    srv.on("POST /auth/logout", { redirect: "https://idp.example/end?client_id=x" });
    mountApp("/help", signedIn());
    await userEvent.click(await screen.findByRole("button", { name: "Sign out" }));
    await waitFor(() => expect(assign).toHaveBeenCalledWith("https://idp.example/end?client_id=x"));
  });
});

describe("parity: requests (§4.7)", () => {
  it("encrypts a note with a counter, sends notify, and the responder sees the note", async () => {
    let sent: Record<string, unknown> | undefined;
    srv.on("POST /api/requests", ({ body }) => {
      sent = body as Record<string, unknown>;
      return Response.json({ id: "req_NOTE0001", expiresAt: future(86400), manageToken: "manage-token-0123456789" });
    });
    mountApp("/request", signedIn({ features: { files: true, requests: true, receipts: true, readOnly: false, notifications: true, maxNoteLength: 10 } }));
    await userEvent.type(await screen.findByLabelText("What do you need?"), "db pw");
    await userEvent.type(screen.getByLabelText(/^Note/), "x".repeat(11));
    expect(screen.getByText(/^11 \/ 10/)).toBeTruthy();
    expect((screen.getByRole("button", { name: "Create request link" }) as HTMLButtonElement).disabled).toBe(true);
    await userEvent.clear(screen.getByLabelText(/^Note/));
    await userEvent.type(screen.getByLabelText(/^Note/), "use VPN");
    expect(screen.getByText("7 / 10")).toBeTruthy();
    await userEvent.click(screen.getByRole("switch", { name: "Email me when the secret is provided" }));
    await userEvent.click(screen.getByRole("button", { name: "Create request link" }));
    const link = (await screen.findByLabelText("Link to send")) as HTMLInputElement;
    expect(sent).toMatchObject({ notify: true });
    expect(typeof sent!.note).toBe("string");
    expect(sent!.note).not.toContain("VPN");
    const rec = loadRequest("req_NOTE0001")!;
    expect(rec.note).toBe("use VPN");
    cleanup();

    // The responder decrypts the note with the key from the link.
    srv.on("GET /api/requests/req_NOTE0001", { id: "req_NOTE0001", label: sent!.label, note: sent!.note, publicKey: rec.publicKey, expiresAt: future(86400), status: "open", requestedBy: "me@example.com" });
    mountApp(link.value.replace(/^https?:\/\/[^/]+/, ""));
    expect(await screen.findByText("db pw")).toBeTruthy();
    expect(screen.getByText(rec.note!)).toBeTruthy();
  });

  it("replaces the key pair and shows the new link", async () => {
    const rec = await storedReq("req_KEYS0001", { label: "keys" });
    srv.on("GET /api/requests/req_KEYS0001/response", { status: "open", secretId: null, ephemeralPublicKey: null, fulfilledAt: null });
    srv.on("PUT /api/requests/req_KEYS0001/key", () => new Response(null, { status: 204 }));
    mountApp("/request");
    const row = await screen.findByRole("listitem", { name: "keys" });
    await within(row).findByText(shown("Awaiting secret"));
    await userEvent.click(within(row).getByRole("button", { name: "Replace key pair" }));
    expect(within(row).getByText(/Links you already sent stop working/)).toBeTruthy();
    await userEvent.click(within(row).getByRole("button", { name: "Replace keys" }));
    expect(await within(row).findByText(/the old one no longer works/)).toBeTruthy();
    const updated = loadRequest("req_KEYS0001")!;
    expect(updated.publicKey).not.toBe(rec.publicKey);
    // Both private parts are replaced and belong to the new hybrid public key.
    expect(updated.privateKey).not.toBe(rec.privateKey);
    expect(updated.pqSeed).not.toBe(rec.pqSeed);
    expect(await requestPublicKeyFromPrivate(b64uDecode(updated.privateKey), b64uDecode(updated.pqSeed))).toEqual(b64uDecode(updated.publicKey));
    expect(srv.calls.find((c) => c.method === "PUT")!.body).toEqual({ publicKey: updated.publicKey });
    const fp = encodeRespondFragment(await publicKeyFingerprint(Uint8Array.from(atob(updated.publicKey.replace(/-/g, "+").replace(/_/g, "/")), (c) => c.charCodeAt(0))), b64uDecode(updated.labelKey));
    // The label key (so the reply token) stays: only the public key changed.
    expect(updated.labelKey).toBe(rec.labelKey);
    await waitFor(() => expect((within(row).getByLabelText("Link to send") as HTMLInputElement).value).toBe(`${window.location.origin}/r/req_KEYS0001#${fp}`));
  });

  it("purge all keeps requests whose revoke fails; the nav badge counts waiting replies", async () => {
    await storedReq("req_PURGE001", { label: "ok" });
    await storedReq("req_PURGE002", { label: "fails" });
    await storedReq("req_PURGE003", { label: "answered" });
    srv.on("GET /api/requests/req_PURGE001/response", { status: "open", secretId: null, ephemeralPublicKey: null, fulfilledAt: null });
    srv.on("GET /api/requests/req_PURGE002/response", { status: "open", secretId: null, ephemeralPublicKey: null, fulfilledAt: null });
    srv.on("GET /api/requests/req_PURGE003/response", { status: "fulfilled", secretId: "s", ephemeralPublicKey: "e", fulfilledAt: new Date().toISOString() });
    srv.on("DELETE /api/requests/req_PURGE001", () => new Response(null, { status: 204 }));
    srv.on("DELETE /api/requests/req_PURGE002", () => Response.json({ error: "db", code: "internal" }, { status: 500 }));
    srv.on("DELETE /api/requests/req_PURGE003", () => new Response(null, { status: 204 }));
    mountApp("/request");
    await waitFor(() => expect(document.querySelector(".nav-badge")?.textContent).toBe("1"));
    expect(screen.getByRole("link", { name: /^Requests\s*, 1 reply waiting$/ })).toBeTruthy();
    await screen.findByText(shown("Secret provided"));
    await userEvent.click(screen.getByRole("button", { name: "Purge all" }));
    await userEvent.click(screen.getByRole("button", { name: "Revoke all and forget" }));
    expect(await screen.findByText(/1 request couldn't be revoked and was kept/)).toBeTruthy();
    expect(loadRequest("req_PURGE001")).toBeNull();
    expect(loadRequest("req_PURGE002")).not.toBeNull();
    expect(loadRequest("req_PURGE003")).toBeNull();
  });
});

describe("W1/W4: receipts, dashboard and help (retry buttons, German)", () => {
  afterEach(() => setLang("en"));

  it("a failed receipt load offers a retry that reloads", async () => {
    let n = 0;
    srv.on("GET /api/receipts", () => (++n === 1 ? Response.json({ error: "db down", code: "internal" }, { status: 500 }) : Response.json(myReceipt())));
    mountApp(`/receipt#${RTOKEN}`);
    expect(await screen.findByText(/Something went wrong on the server/)).toBeTruthy();
    expect(screen.queryByText("db down")).toBeNull();
    await userEvent.click(screen.getByRole("button", { name: "Try again" }));
    expect(await screen.findByRole("button", { name: "Delete secret now" })).toBeTruthy();
  });

  it("a failed delete is shown without a retry button (deletes are never retried)", async () => {
    srv.on("GET /api/receipts", myReceipt());
    srv.on("DELETE /api/receipts", () => Response.json({ error: "x", code: "unavailable" }, { status: 503 }));
    mountApp(`/receipt#${RTOKEN}`);
    await userEvent.click(await screen.findByRole("button", { name: "Delete secret now" }));
    await userEvent.click(screen.getByRole("button", { name: "Delete secret" }));
    expect(await screen.findByText(/temporarily unavailable/)).toBeTruthy();
    expect(screen.queryByRole("button", { name: "Try again" })).toBeNull();
    expect(srv.count("DELETE /api/receipts")).toBe(1);
  });

  it("the receipts list offers 'Check again' when statuses couldn't be loaded", async () => {
    const base = { v: 1 as const, createdAt: new Date().toISOString(), expiresAt: future(), oneTime: true, hasFile: false };
    localStorage.setItem("hush:receipt:sec_LIVE0001", JSON.stringify({ ...base, secretId: "sec_LIVE0001", token: "token-live-000000001" }));
    let n = 0;
    srv.on("GET /api/receipts", () => (++n === 1 ? Response.json({ error: "boom", code: "internal" }, { status: 500 }) : Response.json(myReceipt())));
    mountApp("/receipts");
    expect(await screen.findByText(shown("Unknown"))).toBeTruthy();
    await userEvent.click(screen.getByRole("button", { name: "Check again" }));
    expect(await screen.findByText(shown("Not opened yet"))).toBeTruthy();
    expect(screen.queryByRole("button", { name: "Check again" })).toBeNull();
  });

  it("renders the tracking page in German", async () => {
    setLang("de");
    srv.on("GET /api/receipts", myReceipt({ status: "viewed", views: 3, firstViewedAt: new Date().toISOString(), lastViewedAt: new Date().toISOString(), oneTime: false }));
    mountApp(`/receipt#${RTOKEN}`);
    expect(await screen.findByRole("heading", { name: "Status des Geheimnisses" })).toBeTruthy();
    expect(await screen.findByText("3-mal geöffnet")).toBeTruthy();
    expect(await screen.findByRole("button", { name: "Geheimnis jetzt löschen" })).toBeTruthy();
    expect(document.documentElement.lang).toBe("de");
  });

  it("renders the dashboard with German plurals and switches back to English in place", async () => {
    setLang("de");
    srv.on("GET /api/me/secrets", { items: [myReceipt({ oneTime: false, views: 2 }), myReceipt({ id: "rcpt_2", secretId: "sec_BBBBBBBB", oneTime: false, views: 1 })] });
    srv.on("GET /api/me/requests", { items: [] });
    mountApp("/dashboard", signedIn());
    expect(await screen.findByRole("heading", { name: "Meine Links" })).toBeTruthy();
    expect(await screen.findByText(/^2 Abrufe/)).toBeTruthy();
    expect(screen.getByText(/^1 Abruf,/)).toBeTruthy();
    act(() => setLang("en"));
    expect(await screen.findByRole("heading", { name: "My links" })).toBeTruthy();
    expect(screen.getByText(/^2 views/)).toBeTruthy();
    expect(srv.count("GET /api/me/secrets")).toBe(1);
  });

  it("renders the help page in German", async () => {
    setLang("de");
    mountApp("/help");
    expect(await screen.findByRole("heading", { name: "So funktioniert Hush" })).toBeTruthy();
    expect(screen.getAllByRole("link", { name: "Bestätigungen" })).toHaveLength(2);
    expect(document.body.textContent).not.toMatch(/Read receipts|What this can't protect/);
  });
});
