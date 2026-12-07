// @vitest-environment jsdom
/**
 * Regression tests for the second review round of the web UI: held one-time secrets and the
 * update reload, opens still in flight when the page is left, request statuses learnt from stray
 * proxy answers, uncertain reply sends, the inbox's stored keys, and the per-tab fragment copies.
 * Each block names the finding it pins down; each failed before its fix.
 */
import { act, cleanup, render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter, Route, Routes } from "../lib/router";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type { AppConfig, SecretStatus } from "../api";
import { UpdateNotice } from "../components/UpdateNotice";
import { ConfigProvider } from "../config";
import { b64uDecode, b64uEncode, type Bytes } from "../crypto/encoding";
import { generateLinkKey, sealEnvelope } from "../crypto/envelope";
import { createResponseKey, deriveReplyMac, encodeRespondFragment, generateRequestKeyPair, publicKeyFingerprint, sealRequestTexts } from "../crypto/request";
import { BuildWatcher, MIN_SIGHTINGS, MIN_SPAN_MS, buildWatcher, resetBuildWatcher } from "../lib/buildWatch";
import { heldSecrets } from "../lib/heldSecrets";
import { TERMINAL_KEY, checkStatus, resetStatuses, setStatus, useLocalRequests } from "../lib/requestStatus";
import { loadRequest, saveRequest, type StoredRequest } from "../lib/requestStore";
import { signOut } from "../lib/signOut";
import { DashboardPage } from "../pages/DashboardPage";
import { InboxPage } from "../pages/InboxPage";
import { OpenPage } from "../pages/OpenPage";
import { ReceiptPage } from "../pages/ReceiptPage";
import { RequestCreatePage } from "../pages/RequestCreatePage";
import { RespondPage } from "../pages/RespondPage";
import { renderHook } from "@testing-library/react";
import { fakeServer, testConfig, type FakeServer } from "./server";

const SID = "sec_ABCDEFGH";
const RID = "req_ABCDEFGH";
const FRAG = (path: string) => `hush:frag:${path}`;
let srv: FakeServer;

function mount(path: string, cfg: Partial<AppConfig> = {}) {
  srv.on("GET /api/config", testConfig(cfg));
  window.history.replaceState(null, "", path);
  const [pathname] = path.split("#");
  return render(
    <ConfigProvider>
      <MemoryRouter initialEntries={[pathname!]}>
        <Routes>
          <Route path="s/:id" element={<OpenPage />} />
          <Route path="receipt" element={<ReceiptPage />} />
          <Route path="request" element={<RequestCreatePage />} />
          <Route path="r/:id" element={<RespondPage />} />
          <Route path="inbox/:id" element={<InboxPage />} />
          <Route path="dashboard" element={<DashboardPage />} />
        </Routes>
      </MemoryRouter>
    </ConfigProvider>,
  );
}

const future = (s: number) => new Date(Date.now() + s * 1000).toISOString();
const secretStatus = (over: Partial<SecretStatus> = {}): SecretStatus => ({
  id: SID, oneTime: true, hasFile: false, fileSize: 0, passwordProtected: false, expiresAt: future(3600), ready: true, ...over,
});

async function opened(text: string, key: Bytes, oneTime = true) {
  const { envelope } = await sealEnvelope({ v: 1, type: "text", text }, key);
  return { ciphertext: b64uEncode(envelope), oneTime, hasFile: false, fileSize: 0, passwordProtected: false, downloadUrl: null, downloadToken: null };
}

/** A promise with its resolve function, for answers that arrive when the test says so. */
function later<T>() {
  let resolve!: (v: T) => void;
  const promise = new Promise<T>((r) => (resolve = r));
  return { promise, resolve };
}

const settle = () => act(async () => new Promise((r) => setTimeout(r, 20)));

async function storedRequest(id = RID): Promise<{ rec: StoredRequest; kp: Awaited<ReturnType<typeof generateRequestKeyPair>> }> {
  const kp = await generateRequestKeyPair();
  const rec: StoredRequest = {
    v: 2, id, privateKey: b64uEncode(kp.ecPrivateKeyPkcs8), pqSeed: b64uEncode(kp.pqSeed), publicKey: b64uEncode(kp.publicKey),
    manageToken: "manage-token-0123456789", labelKey: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", label: "VPN secret", createdAt: new Date().toISOString(), expiresAt: future(86400),
  };
  return { rec, kp };
}

beforeEach(() => {
  resetStatuses();
  localStorage.clear();
  sessionStorage.clear();
  srv = fakeServer();
  vi.stubGlobal("URL", Object.assign(URL, { createObjectURL: vi.fn(() => "blob:x"), revokeObjectURL: vi.fn() }));
});
afterEach(() => {
  cleanup();
  heldSecrets.clear();
  resetBuildWatcher();
  vi.useRealTimers();
  vi.unstubAllGlobals();
});

describe("1: a held one-time secret is never lost to the app's own update reload", () => {
  it("holds off the silent reload and hides Reload while anything is held", async () => {
    let now = 0;
    const w = new BuildWatcher("own", () => now, () => null);
    resetBuildWatcher(w);
    for (let i = 0; i < MIN_SIGHTINGS; i++) {
      w.observe("new");
      now += MIN_SPAN_MS / (MIN_SIGHTINGS - 1);
    }
    expect(w.canReloadSilently()).toBe(true);
    srv.on("GET /api/config", testConfig());
    render(
      <ConfigProvider>
        <UpdateNotice />
      </ConfigProvider>,
    );
    expect(await screen.findByRole("button", { name: "Reload" })).toBeTruthy();
    // findBy resolves as soon as the button is in the DOM; the notice subscribes to the watcher in
    // an effect, which a slow machine may not have run yet. Without it, the hold below would go
    // unnoticed until later.
    await settle();

    const key = generateLinkKey();
    const fetched = { envelope: new Uint8Array(40), oneTime: true, fileSize: 0, downloadUrl: null, downloadToken: null } as never;
    act(() => void heldSecrets.set(SID, { status: secretStatus(), fetched, linkKey: key }));
    expect(buildWatcher()).toBe(w);
    expect(w.canReloadSilently()).toBe(false);
    expect(w.snapshot().held).toBe(true);
    expect(screen.queryByRole("button", { name: "Reload" })).toBeNull();

    act(() => void heldSecrets.delete(SID));
    expect(w.canReloadSilently()).toBe(true);
    expect(screen.getByRole("button", { name: "Reload" })).toBeTruthy();
  });

  it("a secret burned after the page was left holds off the reload until it is revealed", async () => {
    let now = 0;
    const w = new BuildWatcher("own", () => now, () => null);
    resetBuildWatcher(w);
    const key = generateLinkKey();
    const answer = later<Response>();
    srv.on(`GET /api/secrets/${SID}`, secretStatus());
    srv.on(`POST /api/secrets/${SID}/open`, () => answer.promise);
    const first = mount(`/s/${SID}#${b64uEncode(key)}`);
    await userEvent.click(await screen.findByRole("button", { name: "Reveal secret" }));
    first.unmount(); // left while it was being opened
    answer.resolve(Response.json(await opened("TOPSECRET", key)));
    await settle();
    expect(heldSecrets.has(SID)).toBe(true);
    for (let i = 0; i < MIN_SIGHTINGS; i++) {
      w.observe("new");
      now += MIN_SPAN_MS;
    }
    expect(w.snapshot().update).toBe("new");
    expect(w.canReloadSilently()).toBe(false);

    mount(`/s/${SID}`);
    await userEvent.click(await screen.findByRole("button", { name: "Reveal secret" }));
    expect((await screen.findByLabelText("Secret content")).textContent).toBe("TOPSECRET");
    // Revealed: no longer held (the revealed page holds the reload itself until it is left).
    expect(heldSecrets.has(SID)).toBe(false);
    cleanup();
    expect(w.canReloadSilently()).toBe(true);
  });
});

describe("2: coming back while the open is still in flight", () => {
  it("waits for that open and offers the secret again instead of 'isn't available'", async () => {
    const key = generateLinkKey();
    const answer = later<Response>();
    let burned = false;
    srv.on(`GET /api/secrets/${SID}`, () => (burned ? Response.json({ error: "gone", code: "not_found" }, { status: 404 }) : Response.json(secretStatus())));
    srv.on(`POST /api/secrets/${SID}/open`, () => {
      burned = true;
      return answer.promise;
    });
    const first = mount(`/s/${SID}#${b64uEncode(key)}`);
    await userEvent.click(await screen.findByRole("button", { name: "Reveal secret" }));
    first.unmount();
    // Back before the answer (in-app navigation: same tab, same memory).
    mount(`/s/${SID}`);
    await settle();
    expect(srv.count(`GET /api/secrets/${SID}`)).toBe(1); // only the first page's lookup
    answer.resolve(Response.json(await opened("TOPSECRET", key)));
    await settle();
    expect(screen.queryByRole("heading", { name: "This secret isn't available" })).toBeNull();
    expect(screen.getByText(/held only in this tab/).closest(".swap-layer")!.classList.contains("is-off")).toBe(false);
    await userEvent.click(screen.getByRole("button", { name: "Reveal secret" }));
    expect((await screen.findByLabelText("Secret content")).textContent).toBe("TOPSECRET");
    expect(srv.count(`POST /api/secrets/${SID}/open`)).toBe(1);
  });

  it("an emailed code verified after the page was left never opens (burns) the secret", async () => {
    srv.on(`GET /api/secrets/${SID}`, secretStatus({ restricted: true }));
    srv.on(`POST /api/secrets/${SID}/code`, {});
    const verified = later<Response>();
    srv.on(`POST /api/secrets/${SID}/code/verify`, () => verified.promise);
    srv.on(`POST /api/secrets/${SID}/open`, await opened("x", generateLinkKey()));
    const page = mount(`/s/${SID}#${b64uEncode(generateLinkKey())}`, {
      auth: { enabled: true, loginUrl: "/auth/login", logoutUrl: "/auth/logout", requireForCreate: false },
      features: { ...testConfig().features, restrictedRecipients: true, emailCodes: true },
    });
    await userEvent.click(await screen.findByText("No account here? Get a code by email"));
    await userEvent.type(screen.getByLabelText("Your email address"), "me@example.com");
    await userEvent.click(screen.getByRole("button", { name: "Email me a code" }));
    await userEvent.type(await screen.findByLabelText("Code from the email"), "123456");
    await userEvent.click(screen.getByRole("button", { name: "Open with code" }));
    page.unmount();
    verified.resolve(new Response(null, { status: 204 }));
    await settle();
    expect(srv.count(`POST /api/secrets/${SID}/code/verify`)).toBe(1);
    expect(srv.count(`POST /api/secrets/${SID}/open`)).toBe(0);
  });
});

describe("3: a stray 404/403/401 never marks a request gone", () => {
  it("only the server's own codes are cached as final, and a later non-final status clears the cache", async () => {
    const { rec } = await storedRequest();
    expect(saveRequest(rec)).toBe(true);
    // An ingress default backend during a rollout: plain 404, no code of ours.
    srv.on(`GET /api/requests/${RID}/response`, () => new Response("default backend - 404", { status: 404 }));
    await checkStatus(rec);
    expect(localStorage.getItem(TERMINAL_KEY)).toBeNull();
    const { result } = renderHook(() => useLocalRequests(false));
    expect(result.current.status(RID)).toBeUndefined();

    srv.on(`GET /api/requests/${RID}/response`, () => Response.json({ error: "x", code: "not_found" }, { status: 404 }));
    await checkStatus(rec);
    expect(JSON.parse(localStorage.getItem(TERMINAL_KEY)!)).toEqual({ [RID]: "gone" });

    // The inbox later reads a real, non-final status: the cached "gone" goes.
    setStatus(RID, "fulfilled");
    expect(JSON.parse(localStorage.getItem(TERMINAL_KEY)!)).toEqual({});
    resetStatuses();
    srv.on(`GET /api/requests/${RID}/response`, { status: "fulfilled", secretId: "sec_reply123", ephemeralPublicKey: null, fulfilledAt: null });
    const before = srv.calls.length;
    const fresh = renderHook(() => useLocalRequests());
    await waitFor(() => expect(fresh.result.current.status(RID)).toBe("fulfilled"));
    expect(srv.calls.length - before).toBe(1);
  });

  it("an old cache that may hold a stray 'gone' is dropped", async () => {
    const { rec } = await storedRequest();
    saveRequest(rec);
    localStorage.setItem("hush:request-terminal", JSON.stringify({ [RID]: "gone" }));
    srv.on(`GET /api/requests/${RID}/response`, { status: "open", secretId: null, ephemeralPublicKey: null, fulfilledAt: null });
    const { result } = renderHook(() => useLocalRequests());
    await waitFor(() => expect(result.current.status(RID)).toBe("open"));
    expect(localStorage.getItem("hush:request-terminal")).toBeNull();
  });

  it("inbox: a proxy's bare 404 is a retryable error, not 'This request is gone'", async () => {
    const { rec } = await storedRequest();
    saveRequest(rec);
    let n = 0;
    srv.on(`GET /api/requests/${RID}/response`, () =>
      ++n === 1 ? new Response("<html>404</html>", { status: 404 }) : Response.json({ status: "open", secretId: null, ephemeralPublicKey: null, fulfilledAt: null }),
    );
    mount(`/inbox/${RID}`);
    await userEvent.click(await screen.findByRole("button", { name: "Try again" }));
    expect(screen.queryByText("This request is gone")).toBeNull();
    expect(await screen.findByRole("heading", { name: "No reply yet" })).toBeTruthy();
    expect(localStorage.getItem(TERMINAL_KEY)).toBeNull();
  });

  it("Purge all revokes a request whose status is unknown, and keeps its key when that fails", async () => {
    const { rec } = await storedRequest();
    saveRequest(rec);
    srv.on(`GET /api/requests/${RID}/response`, () => new Response("<html>404</html>", { status: 404 }));
    srv.on(`DELETE /api/requests/${RID}`, () => new Response("<html>502</html>", { status: 502 }));
    mount("/request");
    const row = await screen.findByRole("listitem", { name: "VPN secret" });
    await waitFor(() => expect(srv.count(`GET /api/requests/${RID}/response`)).toBe(1));
    await settle();
    await userEvent.click(screen.getByRole("button", { name: "Purge all" }));
    await userEvent.click(screen.getByRole("button", { name: "Revoke all and forget" }));
    expect(await screen.findByText(/couldn't be revoked and was kept/)).toBeTruthy();
    expect(srv.count(`DELETE /api/requests/${RID}`)).toBe(1);
    expect(loadRequest(RID)).not.toBeNull();
    expect(row.isConnected).toBe(true);
  });

  it("dashboard: forgetting the key of an unread reply needs a confirmation", async () => {
    const { rec } = await storedRequest();
    saveRequest(rec);
    srv.on("GET /api/me/secrets", { items: [] });
    srv.on("GET /api/me/requests", {
      items: [{ id: RID, label: "", status: "fulfilled", createdAt: future(-60), expiresAt: future(3600), fulfilledAt: future(-30) }],
    });
    mount("/dashboard", {
      auth: { enabled: true, loginUrl: "/auth/login", logoutUrl: "/auth/logout", requireForCreate: false },
      user: { email: "me@example.com", emailVerified: true },
    });
    await userEvent.click(await screen.findByRole("button", { name: "Forget key" }));
    expect(loadRequest(RID)).not.toBeNull();
    await userEvent.click(screen.getByRole("button", { name: "Forget unread reply" }));
    expect(loadRequest(RID)).toBeNull();
  });
});

describe("4: a reply send that may have arrived is remembered across edits", () => {
  async function respondLink() {
    const kp = await generateRequestKeyPair();
    const sealed = await sealRequestTexts("Please send the staging password", "");
    srv.on(`GET /api/requests/${RID}`, {
      id: RID, label: sealed.label, publicKey: b64uEncode(kp.publicKey), expiresAt: future(86400), status: "open", requestedBy: "alice@example.com",
    });
    return `/r/${RID}#${encodeRespondFragment(await publicKeyFingerprint(kp.publicKey), sealed.labelKey)}`;
  }

  it.each([
    ["a proxy's 504", () => new Response("bad gateway", { status: 504 })],
    ["a proxy's 502", () => new Response("<html>502</html>", { status: 502 })],
    ["a dropped connection", () => Promise.reject(new TypeError("Failed to fetch"))],
  ])("%s says the outcome is unknown; a 409 after an edit says it most likely arrived", async (_, first) => {
    let n = 0;
    srv.on(`POST /api/requests/${RID}/response`, () => (++n === 1 ? first() : Response.json({ error: "x", code: "conflict" }, { status: 409 })));
    mount(await respondLink());
    const box = await screen.findByLabelText("Secret", { exact: true });
    await userEvent.type(box, "hunter2");
    await userEvent.click(screen.getByRole("button", { name: "Encrypt and send" }));
    expect(await screen.findByText(/couldn't confirm whether your reply arrived/)).toBeTruthy();
    // Edited: a new encryption, but the earlier send may still have arrived.
    await userEvent.type(box, "!");
    await userEvent.click(screen.getByRole("button", { name: "Encrypt and send" }));
    expect(await screen.findByText(/Your earlier attempt most likely arrived/)).toBeTruthy();
    expect(screen.queryByText(/already has a response/)).toBeNull();
    expect(n).toBe(2);
  });
});

describe("5: a failed status lookup is tried again", () => {
  it("polls unknown statuses with backoff", async () => {
    vi.useFakeTimers({ toFake: ["setInterval", "clearInterval", "Date"] });
    const { rec } = await storedRequest();
    saveRequest(rec);
    srv.on(`GET /api/requests/${RID}/response`, () => Response.json({ error: "x", code: "bad_request" }, { status: 400 }));
    const { result } = renderHook(() => useLocalRequests());
    const lookups = () => srv.count(`GET /api/requests/${RID}/response`);
    await waitFor(() => expect(lookups()).toBe(1));
    await act(async () => void vi.advanceTimersByTime(60_000));
    await waitFor(() => expect(lookups()).toBe(2));
    // Backing off: the next try waits two minutes.
    await act(async () => void vi.advanceTimersByTime(60_000));
    await act(async () => new Promise((r) => setTimeout(r, 20)));
    expect(lookups()).toBe(2);
    srv.on(`GET /api/requests/${RID}/response`, { status: "open", secretId: null, ephemeralPublicKey: null, fulfilledAt: null });
    await act(async () => void vi.advanceTimersByTime(60_000));
    // waitFor can't poll here (it uses setInterval, which is faked): let the lookup finish first.
    await act(async () => new Promise((r) => setTimeout(r, 20)));
    expect(result.current.status(RID)).toBe("open");
    expect(lookups()).toBe(3);
  });

  it("offers Revoke, not Forget, while the status is unknown", async () => {
    const { rec } = await storedRequest();
    saveRequest(rec);
    srv.on(`GET /api/requests/${RID}/response`, () => Response.json({ error: "x", code: "bad_request" }, { status: 400 }));
    mount("/request");
    const row = await screen.findByRole("listitem", { name: "VPN secret" });
    await waitFor(() => expect(srv.count(`GET /api/requests/${RID}/response`)).toBe(1));
    await settle();
    expect(within(row).getByRole("button", { name: "Revoke" })).toBeTruthy();
    expect(within(row).queryByRole("button", { name: "Forget" })).toBeNull();
  });
});

describe("6: the inbox reads its stored keys again when they change", () => {
  it("a key imported in another tab shows up without a reload", async () => {
    const { rec } = await storedRequest();
    srv.on(`GET /api/requests/${RID}/response`, { status: "open", secretId: null, ephemeralPublicKey: null, fulfilledAt: null });
    mount(`/inbox/${RID}`);
    expect(await screen.findByRole("heading", { name: "Inbox key missing" })).toBeTruthy();
    // Another tab stores it: only a storage event tells this one.
    localStorage.setItem(`hush:req:${RID}`, JSON.stringify(rec));
    await settle(); // the page's storage listener is attached in an effect
    act(() => void window.dispatchEvent(new StorageEvent("storage", { key: `hush:req:${RID}` })));
    expect(await screen.findByRole("heading", { name: "No reply yet" })).toBeTruthy();
  });

  it("new keys clear the key error and open the reply", async () => {
    const { rec, kp } = await storedRequest();
    const { linkKey, responseKeyMaterial } = await createResponseKey(RID, kp.publicKey);
    const replyMac = await deriveReplyMac(b64uDecode(rec.labelKey), RID, responseKeyMaterial);
    const { envelope } = await sealEnvelope({ v: 1, type: "text", text: "the answer", replyMac }, linkKey);
    saveRequest({ ...rec, privateKey: b64uEncode(new Uint8Array(40)) }); // damaged copy
    srv.on(`GET /api/requests/${RID}/response`, { status: "fulfilled", secretId: "resp_secret1", ephemeralPublicKey: b64uEncode(responseKeyMaterial), fulfilledAt: null });
    srv.on("GET /api/secrets/resp_secret1", { ...secretStatus(), id: "resp_secret1" });
    srv.on("POST /api/secrets/resp_secret1/open", { ...(await opened("x", linkKey)), ciphertext: b64uEncode(envelope) });
    mount(`/inbox/${RID}`);
    expect(await screen.findByText(/can't decrypt the reply/)).toBeTruthy();
    await settle(); // the page subscribes to stored requests in an effect
    act(() => void saveRequest(rec)); // the good copy, imported in this tab
    await userEvent.click(await screen.findByRole("button", { name: "Reveal reply" }));
    expect((await screen.findByLabelText("Secret content")).textContent).toBe("the answer");
    expect(screen.queryByText(/can't decrypt the reply/)).toBeNull();
  });
});

describe("7: the per-tab fragment copy goes once it has no more use", () => {
  it("one-time secret: dropped when handed out; coming back still works from memory", async () => {
    const key = generateLinkKey();
    const answer = later<Response>();
    srv.on(`GET /api/secrets/${SID}`, secretStatus());
    srv.on(`POST /api/secrets/${SID}/open`, () => answer.promise);
    const first = mount(`/s/${SID}#${b64uEncode(key)}`);
    await userEvent.click(await screen.findByRole("button", { name: "Reveal secret" }));
    expect(sessionStorage.getItem(FRAG(`/s/${SID}`))).toBe(b64uEncode(key));
    first.unmount();
    answer.resolve(Response.json(await opened("TOPSECRET", key)));
    await settle();
    expect(sessionStorage.getItem(FRAG(`/s/${SID}`))).toBeNull();
    // Back (no key in the URL or in storage any more): the key held in memory opens it.
    mount(`/s/${SID}`);
    await userEvent.click(await screen.findByRole("button", { name: "Reveal secret" }));
    expect((await screen.findByLabelText("Secret content")).textContent).toBe("TOPSECRET");
    expect(screen.queryByLabelText("Decryption key")).toBeNull();
  });

  it("multi-view secret: kept, so a reload still opens it", async () => {
    const key = generateLinkKey();
    srv.on(`GET /api/secrets/${SID}`, secretStatus({ oneTime: false }));
    srv.on(`POST /api/secrets/${SID}/open`, await opened("again", key, false));
    mount(`/s/${SID}#${b64uEncode(key)}`);
    await userEvent.click(await screen.findByRole("button", { name: "Reveal secret" }));
    expect((await screen.findByLabelText("Secret content")).textContent).toBe("again");
    expect(sessionStorage.getItem(FRAG(`/s/${SID}`))).toBe(b64uEncode(key));
  });

  it.each([
    ["the server's own 404", () => Response.json({ error: "gone", code: "not_found" }, { status: 404 }), null],
    ["a proxy's bare 404", () => new Response("<html>404</html>", { status: 404 }), "kept"],
  ])("gone after %s", async (_, answer, kept) => {
    const key = b64uEncode(generateLinkKey());
    srv.on(`GET /api/secrets/${SID}`, answer);
    mount(`/s/${SID}#${key}`);
    expect(await screen.findByRole("heading", { name: "This secret isn't available" })).toBeTruthy();
    expect(sessionStorage.getItem(FRAG(`/s/${SID}`))).toBe(kept ? key : null);
  });

  it.each([
    ["pending", true],
    ["viewed", true],
    ["burned", false],
    ["revoked", false],
  ])("receipt %s: the token copy is kept only while the secret can still be opened", async (status, kept) => {
    const token = "receipt-token-0123456789";
    srv.on("GET /api/receipts", {
      secretId: SID, status, createdAt: future(-60), expiresAt: future(3600), views: status === "pending" ? 0 : 1, oneTime: true, hasFile: false,
      firstViewedAt: status === "pending" ? null : future(-30), lastViewedAt: null, viewerEmail: null, accessMethod: null,
    });
    mount(`/receipt#${token}`);
    await waitFor(() => expect(srv.count("GET /api/receipts")).toBe(1));
    await settle();
    expect(sessionStorage.getItem(FRAG("/receipt"))).toBe(kept ? token : null);
  });

  it.each([
    ["open", true],
    ["fulfilling", true],
    ["fulfilled", false],
    ["expired", false],
  ])("request %s: the link copy is kept only while a reply can still be sent", async (status, kept) => {
    const kp = await generateRequestKeyPair();
    const sealed = await sealRequestTexts("label", "");
    srv.on(`GET /api/requests/${RID}`, { id: RID, label: sealed.label, publicKey: b64uEncode(kp.publicKey), expiresAt: future(86400), status, requestedBy: null });
    const frag = encodeRespondFragment(await publicKeyFingerprint(kp.publicKey), sealed.labelKey);
    mount(`/r/${RID}#${frag}`);
    await waitFor(() => expect(srv.count(`GET /api/requests/${RID}`)).toBe(1));
    await settle();
    expect(sessionStorage.getItem(FRAG(`/r/${RID}`))).toBe(kept ? frag : null);
  });

  it("request: dropped once the reply is sent", async () => {
    const kp = await generateRequestKeyPair();
    const sealed = await sealRequestTexts("label", "");
    srv.on(`GET /api/requests/${RID}`, { id: RID, label: sealed.label, publicKey: b64uEncode(kp.publicKey), expiresAt: future(86400), status: "open", requestedBy: null });
    srv.on(`POST /api/requests/${RID}/response`, Response.json({ secretId: "resp_1234567", uploadToken: null }, { status: 201 }));
    mount(`/r/${RID}#${encodeRespondFragment(await publicKeyFingerprint(kp.publicKey), sealed.labelKey)}`);
    await userEvent.type(await screen.findByLabelText("Secret", { exact: true }), "answer");
    await userEvent.click(screen.getByRole("button", { name: "Encrypt and send" }));
    expect(await screen.findByRole("heading", { name: "Sent" })).toBeTruthy();
    expect(sessionStorage.getItem(FRAG(`/r/${RID}`))).toBeNull();
  });

  it("sign-out drops every copy, except the page that signs out only to switch accounts", async () => {
    srv.on("POST /auth/logout", { redirect: "/" });
    const fill = () => {
      sessionStorage.setItem(FRAG("/s/sec_one11111"), "k1");
      sessionStorage.setItem(FRAG("/receipt"), "t1");
      sessionStorage.setItem("hush:lang-hint", "unrelated");
    };
    fill();
    await signOut("/auth/logout");
    expect(sessionStorage.getItem(FRAG("/s/sec_one11111"))).toBeNull();
    expect(sessionStorage.getItem(FRAG("/receipt"))).toBeNull();
    expect(sessionStorage.getItem("hush:lang-hint")).toBe("unrelated");
    fill();
    await signOut("/auth/logout", "/s/sec_one11111");
    expect(sessionStorage.getItem(FRAG("/s/sec_one11111"))).toBe("k1");
    expect(sessionStorage.getItem(FRAG("/receipt"))).toBeNull();
  });
});
