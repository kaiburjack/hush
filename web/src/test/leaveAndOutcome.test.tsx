// @vitest-environment jsdom
/**
 * Regression tests for a web review (ported from its scratch probes, which showed the broken
 * behaviour): an unconfirmed outcome (503 outcome_unknown) worded for the action that got it,
 * work that kept running after the user left the page, a key added to the URL later, the custom
 * expiry showing one value and submitting another, and nav-badge status checks all at once.
 */
import { act, cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { BrowserRouter, Link, MemoryRouter, Route, Routes } from "../lib/router";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { ApiError, type PublicRequest } from "../api";
import { SecretOpener } from "../components/SecretOpener";
import { ConfigProvider } from "../config";
import { b64uEncode } from "../crypto/encoding";
import { generateLinkKey, sealEnvelope } from "../crypto/envelope";
import { encryptFile, encryptedSize, generateFileNonce } from "../crypto/file";
import {
  encodeRespondFragment,
  generateRequestKeyPair,
  publicKeyFingerprint,
  sealRequestTexts,
  type RequestKeyPair,
} from "../crypto/request";
import { DELETE_OVERRIDES, describeError } from "../i18n/errors";
import { listReceipts } from "../lib/receiptStore";
import { TERMINAL_KEY, resetStatuses, useLocalRequests } from "../lib/requestStatus";
import { saveRequest, type StoredRequest } from "../lib/requestStore";
import { CreatePage } from "../pages/CreatePage";
import { OpenPage } from "../pages/OpenPage";
import { RespondPage } from "../pages/RespondPage";
import { fakeServer, testConfig, type FakeServer } from "./server";

let srv: FakeServer;
/** Every upload started (method and URL). */
let puts: string[];

/** XHR stand-in for uploads: records the PUT and succeeds shortly after. */
class FakeXHR {
  upload: { onprogress: ((e: unknown) => void) | null; onload: (() => void) | null } = { onprogress: null, onload: null };
  status = 204;
  responseText = "";
  onload: (() => void) | null = null;
  onerror: (() => void) | null = null;
  onabort: (() => void) | null = null;
  withCredentials = false;
  open(m: string, u: string) {
    puts.push(`${m} ${u}`);
  }
  setRequestHeader() {}
  getAllResponseHeaders() {
    return "";
  }
  getResponseHeader() {
    return null;
  }
  abort() {
    this.onabort?.();
  }
  send(b: Blob) {
    setTimeout(() => {
      this.upload.onprogress?.({ loaded: b.size, total: b.size, lengthComputable: true });
      this.onload?.();
    }, 5);
  }
}

/** A promise the test resolves by hand, to hold a server answer until the user has left. */
function gate() {
  let release!: () => void;
  const p = new Promise<void>((r) => (release = r));
  return { p, release };
}

const future = (s = 3600) => new Date(Date.now() + s * 1000).toISOString();
const settle = () => act(() => new Promise((r) => setTimeout(r, 50)));

beforeEach(() => {
  localStorage.clear();
  sessionStorage.clear();
  resetStatuses();
  puts = [];
  srv = fakeServer();
  vi.stubGlobal("XMLHttpRequest", FakeXHR);
});
afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
});

/** A page plus an "away" link (in-app navigation that unmounts it) and the page to land on. */
function withAway(path: string, page: React.ReactNode, at = path) {
  return render(
    <ConfigProvider>
      <MemoryRouter initialEntries={[at]}>
        <Link to="/away">away</Link>
        <Link to={at}>back</Link>
        <Routes>
          <Route path={path} element={page} />
          <Route path="away" element={<p>elsewhere</p>} />
        </Routes>
      </MemoryRouter>
    </ConfigProvider>,
  );
}

async function leave() {
  await userEvent.click(screen.getByText("away"));
  await screen.findByText("elsewhere");
}

// ---- 1. outcome_unknown is worded for the action ----

describe("outcome_unknown", () => {
  it("is not described as 'the secret may have been opened' outside opening", () => {
    const e = new ApiError(503, "outcome_unknown", "x");
    expect(describeError(e)).not.toMatch(/opened/);
    expect(describeError(e, DELETE_OVERRIDES)).toMatch(/couldn't confirm the deletion/);
  });

  it("CreatePage: says the link may have been created but was never shown", async () => {
    srv.on("GET /api/config", testConfig());
    srv.on("POST /api/secrets", Response.json({ error: "x", code: "outcome_unknown" }, { status: 503 }));
    withAway("/", <CreatePage />);
    await userEvent.type(await screen.findByLabelText("Secret", { exact: true }), "hello");
    await userEvent.click(screen.getByRole("button", { name: "Encrypt and create link" }));
    const alert = await screen.findByText(/couldn't confirm whether the link was created/);
    expect(alert.textContent).not.toMatch(/may have been opened/);
  });

  describe("RespondPage", () => {
    const ID = "req_ABCDEFGH";
    let kp: RequestKeyPair;
    beforeEach(async () => {
      kp ??= await generateRequestKeyPair();
    });

    async function respondTo(path = `/r/${ID}`, withFragment = true) {
      const sealed = await sealRequestTexts("LABEL-TEXT", "");
      const fp = await publicKeyFingerprint(kp.publicKey);
      srv.on("GET /api/config", testConfig());
      srv.on(`GET /api/requests/${ID}`, {
        id: ID,
        label: sealed.label,
        publicKey: b64uEncode(kp.publicKey),
        expiresAt: future(86400),
        status: "open",
        requestedBy: "alice@example.com",
      } satisfies PublicRequest);
      const fragment = encodeRespondFragment(fp, sealed.labelKey);
      window.history.replaceState(null, "", withFragment ? `${path}#${fragment}` : path);
      return fragment;
    }

    it("says the reply may have been delivered; sending again and a 409 then say it most likely arrived", async () => {
      let n = 0;
      srv.on(`POST /api/requests/${ID}/response`, () =>
        ++n === 1
          ? Response.json({ error: "x", code: "outcome_unknown" }, { status: 503 })
          : Response.json({ error: "x", code: "conflict" }, { status: 409 }),
      );
      await respondTo();
      withAway("r/:id", <RespondPage />, `/r/${ID}`);
      await userEvent.type(await screen.findByLabelText("Secret", { exact: true }), "hunter2");
      await userEvent.click(screen.getByRole("button", { name: "Encrypt and send" }));
      expect(await screen.findByText(/couldn't confirm whether your reply arrived; it may have been delivered/)).toBeTruthy();
      expect(screen.queryByText(/may have been opened/)).toBeNull();
      // Sending again is offered: it resends the same encrypted reply.
      await userEvent.click(screen.getByRole("button", { name: "Send again" }));
      await waitFor(() => expect(n).toBe(2));
      expect(await screen.findByText(/Your earlier attempt most likely arrived/)).toBeTruthy();
      expect(screen.queryByText(/This request already has a response/)).toBeNull();
      const posts = srv.calls.filter((c) => c.method === "POST");
      expect(posts[1]!.body).toEqual(posts[0]!.body);
    });

    it("leaving while a file reply is being sent withdraws it with its upload token and uploads nothing", async () => {
      const g = gate();
      srv.on(`POST /api/requests/${ID}/response`, async () => {
        await g.p;
        return Response.json({ secretId: "resp_1234567", uploadToken: "upload-token-xyz" }, { status: 201 });
      });
      srv.on("DELETE /api/secrets/resp_1234567", () => new Response(null, { status: 204 }));
      await respondTo();
      withAway("r/:id", <RespondPage />, `/r/${ID}`);
      await userEvent.click(await screen.findByRole("tab", { name: /file/i }));
      fireEvent.change(document.querySelector('input[type="file"]')!, {
        target: { files: [new File(["x".repeat(5000)], "a.txt", { type: "text/plain" })] },
      });
      await userEvent.click(screen.getByRole("button", { name: "Encrypt and send" }));
      await waitFor(() => expect(srv.count(`POST /api/requests/${ID}/response`)).toBe(1));
      await leave();
      g.release();
      await settle();
      expect(puts).toEqual([]);
      const del = srv.calls.filter((c) => c.method === "DELETE");
      expect(del).toHaveLength(1);
      expect(del[0]!.url).toContain("/api/secrets/resp_1234567");
      expect(del[0]!.headers.get("X-Upload-Token")).toBe("upload-token-xyz");
    });

    it("a fragment added to the URL later is consumed: the form appears and the address bar is stripped", async () => {
      const fragment = await respondTo(`/r/${ID}`, false);
      render(
        <ConfigProvider>
          <BrowserRouter>
            <Routes>
              <Route path="r/:id" element={<RespondPage />} />
            </Routes>
          </BrowserRouter>
        </ConfigProvider>,
      );
      expect(await screen.findByText("Can't verify this request link")).toBeTruthy();
      await act(async () => {
        window.history.replaceState(null, "", `/r/${ID}#${fragment}`);
        window.dispatchEvent(new HashChangeEvent("hashchange"));
      });
      expect(await screen.findByText("LABEL-TEXT")).toBeTruthy();
      expect(screen.getByLabelText("Secret", { exact: true })).toBeTruthy();
      expect(window.location.hash).toBe("");
    });
  });
});

// ---- 2. leaving the page stops the work ----

describe("leaving the page", () => {
  const created = { id: "sec_ABCDEFGH", expiresAt: future(), receiptToken: "rcpt_0123456789abcdef", uploadToken: "up_0123456789abcdef", restricted: false };

  it("CreatePage (file): a secret created after leaving is deleted with its upload token; no upload, no receipt", async () => {
    const g = gate();
    srv.on("GET /api/config", testConfig());
    srv.on("POST /api/secrets", async () => {
      await g.p;
      return Response.json(created, { status: 201 });
    });
    srv.on(`DELETE /api/secrets/${created.id}`, () => new Response(null, { status: 204 }));
    withAway("/", <CreatePage />);
    await userEvent.click(await screen.findByRole("tab", { name: /file/i }));
    fireEvent.change(document.querySelector('input[type="file"]')!, {
      target: { files: [new File(["x".repeat(5000)], "a.txt", { type: "text/plain" })] },
    });
    await userEvent.click(screen.getByRole("button", { name: "Encrypt and create link" }));
    await waitFor(() => expect(srv.count("POST /api/secrets")).toBe(1));
    await leave();
    g.release();
    await settle();
    expect(puts).toEqual([]);
    const del = srv.calls.filter((c) => c.method === "DELETE");
    expect(del).toHaveLength(1);
    expect(del[0]!.headers.get("X-Upload-Token")).toBe(created.uploadToken);
    expect(listReceipts()).toEqual([]);
  });

  it("CreatePage (text): a secret created after leaving is revoked with its receipt; no receipt stored", async () => {
    const g = gate();
    srv.on("GET /api/config", testConfig());
    srv.on("POST /api/secrets", async () => {
      await g.p;
      return Response.json({ ...created, uploadToken: null }, { status: 201 });
    });
    srv.on("DELETE /api/receipts", () => new Response(null, { status: 204 }));
    withAway("/", <CreatePage />);
    await userEvent.type(await screen.findByLabelText("Secret", { exact: true }), "hello");
    await userEvent.click(screen.getByRole("switch", { name: /Get a read receipt|read receipt/i }));
    await userEvent.click(screen.getByRole("button", { name: "Encrypt and create link" }));
    await waitFor(() => expect(srv.count("POST /api/secrets")).toBe(1));
    await leave();
    g.release();
    await settle();
    const del = srv.calls.filter((c) => c.method === "DELETE");
    expect(del.map((c) => c.url.split("?")[0])).toEqual(["/api/receipts"]);
    expect(del[0]!.headers.get("X-Receipt-Token")).toBe(created.receiptToken);
    expect(listReceipts()).toEqual([]);
  });

  it("SecretOpener: a file opened after leaving is neither downloaded nor saved, and is offered again on coming back", async () => {
    const key = generateLinkKey();
    const data = new Blob(["secret file body"]);
    const meta = { v: 1 as const, type: "file" as const, name: "f.txt", mime: "text/plain", size: data.size, chunkSize: 1 << 20, nonce: generateFileNonce() };
    const { envelope, keys } = await sealEnvelope(meta, key);
    const encBytes = new Uint8Array(await (await encryptFile(data, keys.fileKey, meta.nonce)).arrayBuffer());
    const ID = "sec_OPENLEFT";
    const g = gate();
    srv.on("GET /api/config", testConfig());
    srv.on(`GET /api/secrets/${ID}`, { id: ID, oneTime: true, hasFile: true, fileSize: encryptedSize(data.size), passwordProtected: false, expiresAt: future(), ready: true });
    srv.on(`POST /api/secrets/${ID}/open`, async () => {
      await g.p;
      return Response.json({ ciphertext: b64uEncode(envelope), oneTime: true, hasFile: true, fileSize: encBytes.length, passwordProtected: false, downloadUrl: `/api/secrets/${ID}/file`, downloadToken: "dl" });
    });
    srv.on(`GET /api/secrets/${ID}/file`, () => new Response(encBytes));
    const saved = vi.fn(() => "blob:x");
    vi.stubGlobal("URL", Object.assign(URL, { createObjectURL: saved, revokeObjectURL: vi.fn() }));
    withAway("s", <SecretOpener secretId={ID} linkKey={key} />, "/s");
    await userEvent.click(await screen.findByRole("button", { name: /reveal/i }));
    await waitFor(() => expect(srv.count(`POST /api/secrets/${ID}/open`)).toBe(1));
    await leave();
    g.release();
    await settle();
    expect(srv.count(`GET /api/secrets/${ID}/file`)).toBe(0);
    expect(saved).not.toHaveBeenCalled();

    // Back on the page: the burned secret is still here (held in this tab), not opened again.
    await userEvent.click(screen.getByText("back"));
    expect(await screen.findByText(/held only in this tab/)).toBeTruthy();
    await userEvent.click(screen.getByRole("button", { name: /reveal and download/i }));
    await waitFor(() => expect(saved).toHaveBeenCalledTimes(1));
    expect(srv.count(`POST /api/secrets/${ID}/open`)).toBe(1);
    expect(srv.count(`GET /api/secrets/${ID}/file`)).toBe(1);
  });
});

// ---- 4. a key added later ----

it("OpenPage: a key appended to the URL later is used and stripped from the address bar", async () => {
  srv.on("GET /api/config", testConfig());
  srv.on("GET /api/secrets/abcdefgh123", { id: "abcdefgh123", oneTime: true, hasFile: false, fileSize: 0, passwordProtected: false, expiresAt: future(), ready: true });
  window.history.replaceState(null, "", "/s/abcdefgh123");
  render(
    <ConfigProvider>
      <BrowserRouter>
        <Routes>
          <Route path="s/:id" element={<OpenPage />} />
        </Routes>
      </BrowserRouter>
    </ConfigProvider>,
  );
  expect(await screen.findByLabelText(/key/i)).toBeTruthy();
  await act(async () => {
    window.location.hash = "#" + b64uEncode(generateLinkKey());
    window.dispatchEvent(new HashChangeEvent("hashchange"));
  });
  await waitFor(() => expect(screen.queryByLabelText(/key/i)).toBeNull());
  expect(window.location.hash).toBe("");
  expect(screen.getByRole("button", { name: /reveal/i })).toHaveProperty("disabled", false);
});

// ---- 7. custom expiry ----

it("custom expiry: a non-preset default of 1800 s shows 30 minutes (what is submitted)", async () => {
  srv.on("GET /api/config", testConfig({ limits: { ...testConfig().limits, expiries: [3600, 86400], defaultExpiry: 1800 } }));
  srv.on("POST /api/secrets", Response.json({ id: "sec_EXPIRY01", expiresAt: future(1800), receiptToken: null, uploadToken: null, restricted: false }, { status: 201 }));
  withAway("/", <CreatePage />);
  await userEvent.type(await screen.findByLabelText("Secret", { exact: true }), "x");
  expect((screen.getByLabelText(/amount/i) as HTMLInputElement).value).toBe("30");
  expect((screen.getByLabelText(/unit/i) as HTMLSelectElement).selectedOptions[0]!.textContent).toMatch(/minute/);
  await userEvent.click(screen.getByRole("button", { name: "Encrypt and create link" }));
  await waitFor(() => expect(srv.count("POST /api/secrets")).toBe(1));
  expect((srv.calls.find((c) => c.method === "POST")!.body as { expiresIn: number }).expiresIn).toBe(1800);
});

// ---- 8. nav-badge status checks ----

describe("stored request statuses", () => {
  async function store(n: number): Promise<StoredRequest[]> {
    const kp = await generateRequestKeyPair();
    return Array.from({ length: n }, (_, i) => {
      const rec: StoredRequest = {
        v: 2,
        id: `req_STATUS${String(i).padStart(3, "0")}`,
        privateKey: b64uEncode(kp.ecPrivateKeyPkcs8),
        pqSeed: b64uEncode(kp.pqSeed),
        publicKey: b64uEncode(kp.publicKey),
        manageToken: `manage-token-${i}-0123456789`,
        labelKey: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
        label: "",
        createdAt: new Date().toISOString(),
        expiresAt: future(86400),
      };
      saveRequest(rec);
      return rec;
    });
  }

  function Badge() {
    const { recs, status } = useLocalRequests(true);
    return <p>{recs.map((r) => status(r.id) ?? "?").join(",")}</p>;
  }

  it("checks at most four at a time, and never again for terminal ones (also after a reload)", async () => {
    const recs = await store(12);
    let running = 0;
    let peak = 0;
    for (const [i, r] of recs.entries()) {
      srv.on(`GET /api/requests/${r.id}/response`, async () => {
        running++;
        peak = Math.max(peak, running);
        await new Promise((res) => setTimeout(res, 5));
        running--;
        return Response.json({ status: i % 2 === 0 ? "expired" : "open" });
      });
    }
    render(<Badge />);
    // All answered (calls are recorded when sent; the terminal ones are remembered on the answer).
    await waitFor(() => expect(screen.getByText(/^(expired|open)(,(expired|open)){11}$/)).toBeTruthy(), { timeout: 3000 });
    expect(srv.calls.filter((c) => c.method === "GET")).toHaveLength(12);
    expect(peak).toBeLessThanOrEqual(4);
    expect(peak).toBeGreaterThan(1);
    expect(Object.keys(JSON.parse(localStorage.getItem(TERMINAL_KEY)!) as object)).toHaveLength(6);

    // A new page load: only the open ones are looked up again.
    cleanup();
    resetStatuses();
    const before = srv.calls.length;
    render(<Badge />);
    await waitFor(() => expect(srv.calls.length - before).toBe(6));
    await settle();
    expect(srv.calls.length - before).toBe(6);
    expect(srv.calls.slice(before).every((c) => recs.findIndex((r) => c.url.includes(r.id)) % 2 === 1)).toBe(true);
  });
});
