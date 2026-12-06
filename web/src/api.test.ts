import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { ApiError, api, downloadEncrypted, resetRuntimeConfig, safeRedirect, uploadFile } from "./api";
import { UiError } from "./i18n/errors";
import { testConfig } from "./test/server";

/** Minimal valid bodies for the responses the client validates (W5 item 8). */
export const VALID: Record<string, unknown> = {
  config: testConfig(),
  status: { id: "x", oneTime: true, hasFile: false, fileSize: 0, passwordProtected: false, expiresAt: "2030-01-01T00:00:00Z", ready: true },
  open: { ciphertext: "AQA", oneTime: true, hasFile: false, fileSize: 0, passwordProtected: false, downloadUrl: null, downloadToken: null },
  receipt: {
    secretId: "s", createdAt: "2030-01-01T00:00:00Z", expiresAt: "2030-01-02T00:00:00Z", oneTime: true, hasFile: false,
    status: "pending", views: 0, firstViewedAt: null, lastViewedAt: null,
  },
  request: { id: "r", label: "", publicKey: "AA", expiresAt: "2030-01-01T00:00:00Z", status: "open", requestedBy: null },
  response: { status: "open", secretId: null, ephemeralPublicKey: null, fulfilledAt: null },
  created: { id: "s", expiresAt: "2030-01-01T00:00:00Z", receiptToken: null, uploadToken: null },
  createdRequest: { id: "r", expiresAt: "2030-01-01T00:00:00Z", manageToken: "m" },
  responded: { secretId: "s", uploadToken: null },
};

/** A well-formed answer for whichever endpoint was called. */
function validFor(url: string, init: RequestInit): Response {
  const m = (init.method ?? "GET").toUpperCase();
  if (url === "/api/config") return Response.json(VALID.config);
  if (/^\/api\/secrets\/[^/]+\/open$/.test(url)) return Response.json(VALID.open);
  if (m === "GET" && /^\/api\/secrets\/[^/]+$/.test(url)) return Response.json(VALID.status);
  if (m === "GET" && url === "/api/receipts") return Response.json(VALID.receipt);
  if (m === "GET" && /^\/api\/requests\/[^/]+\/response$/.test(url)) return Response.json(VALID.response);
  if (m === "GET" && /^\/api\/requests\/[^/]+$/.test(url)) return Response.json(VALID.request);
  if (m === "POST" && url === "/api/secrets") return Response.json(VALID.created);
  if (m === "POST" && url === "/api/requests") return Response.json(VALID.createdRequest);
  if (m === "POST" && /^\/api\/requests\/[^/]+\/response$/.test(url)) return Response.json(VALID.responded);
  if (m === "GET" && /^\/api\/me\/(secrets|requests)$/.test(url)) return Response.json({ items: [] });
  return Response.json({});
}

type Call = { url: string; init: RequestInit };
let calls: Call[];
let respond: (url: string, init: RequestInit) => Response | Promise<Response>;

beforeEach(() => {
  calls = [];
  respond = validFor;
  // Every test starts in same-origin mode (no /config.json), whatever ran before it: the runtime
  // config is read once per page, so a test's `respond` must never answer it.
  resetRuntimeConfig();
  vi.stubGlobal("fetch", vi.fn(async (url: string, init: RequestInit = {}) => {
    if (url === "/config.json") return Response.json({ error: "not found" }, { status: 404 });
    calls.push({ url, init });
    return respond(url, init);
  }));
});
afterEach(() => vi.unstubAllGlobals());

const headersOf = (c: Call) => new Headers(c.init.headers as HeadersInit);

async function caught(p: Promise<unknown>): Promise<ApiError> {
  const e = await p.then(() => null, (x: unknown) => x);
  expect(e).toBeInstanceOf(ApiError);
  return e as ApiError;
}

describe("api request shape", () => {
  it("GETs carry no CSRF header; every state-changing call does", async () => {
    await api.config();
    await api.secretStatus("abc");
    respond = () => new Response(null, { status: 204 });
    await api.revokeReceipt("tok");
    await api.deletePendingSecret("sid", "upl");
    await api.cancelRequest("rid", "mt");
    await api.revokeMySecret("sid");
    await api.cancelMyRequest("rid");
    respond = validFor;
    await api.openSecret("abc");
    await api.createSecret({ ciphertext: "c", expiresIn: 1, oneTime: true, passwordProtected: false, hasFile: false, fileSize: 0 });
    await api.createRequest({ publicKey: "p", replyVerifier: "v", label: "", expiresIn: 1, responseExpiresIn: 1 });
    await api.respondToRequest("rid", "reply-token", { ciphertext: "c", ephemeralPublicKey: "e", hasFile: false, fileSize: 0 });
    for (const c of calls) {
      const method = c.init.method ?? "GET";
      expect(headersOf(c).get("X-Hush-Client"), `${method} ${c.url}`).toBe(method === "GET" ? null : "1");
      expect(c.init.credentials).toBe("same-origin");
      expect(c.init.cache).toBe("no-store");
    }
  });

  it("sends JSON bodies with a JSON content type only when there is a body", async () => {
    await api.createSecret({ ciphertext: "c", expiresIn: 60, oneTime: false, passwordProtected: true, hasFile: false, fileSize: 0 });
    const c = calls[0]!;
    expect(c.init.method).toBe("POST");
    expect(c.url).toBe("/api/secrets");
    expect(headersOf(c).get("Content-Type")).toBe("application/json");
    expect(JSON.parse(c.init.body as string)).toEqual({ ciphertext: "c", expiresIn: 60, oneTime: false, passwordProtected: true, hasFile: false, fileSize: 0 });
    await api.openSecret("x");
    expect(headersOf(calls[1]!).get("Content-Type")).toBeNull();
    expect(calls[1]!.init.body).toBeUndefined();
  });

  it("puts tokens in headers, never in URLs", async () => {
    await api.receipt("rcpt-token");
    await api.requestResponse("rid", "manage-token");
    await api.getRequest("rid", "reply-token");
    await api.respondToRequest("rid", "reply-token", { ciphertext: "c", ephemeralPublicKey: "e", hasFile: false, fileSize: 0 }).catch(() => undefined);
    for (const c of calls) {
      expect(c.url).not.toMatch(/token/);
    }
    expect(headersOf(calls[0]!).get("X-Receipt-Token")).toBe("rcpt-token");
    expect(headersOf(calls[1]!).get("X-Request-Token")).toBe("manage-token");
    // The responder's reply token (§1.4) on both of the responder's calls.
    expect(headersOf(calls[2]!).get("X-Reply-Token")).toBe("reply-token");
    expect(headersOf(calls[3]!).get("X-Reply-Token")).toBe("reply-token");
  });

  it("encodes ids so they can't escape their path segment", async () => {
    await api.secretStatus("../../me/secrets");
    await api.getRequest("a/b?c#d", "t");
    expect(calls[0]!.url).toBe("/api/secrets/..%2F..%2Fme%2Fsecrets");
    expect(calls[1]!.url).toBe("/api/requests/a%2Fb%3Fc%23d");
  });

  it("returns undefined for 204 and parsed JSON otherwise", async () => {
    respond = () => new Response(null, { status: 204 });
    expect(await api.revokeReceipt("t")).toBeUndefined();
    respond = () => Response.json(VALID.status);
    expect(await api.secretStatus("x")).toEqual(VALID.status);
  });
});

describe("api error mapping", () => {
  it("uses the server's message and code when present", async () => {
    respond = () => Response.json({ error: "secret not found — it may have expired", code: "not_found" }, { status: 404 });
    const e = await caught(api.openSecret("x"));
    expect(e).toMatchObject({ status: 404, code: "not_found", message: "secret not found — it may have expired" });
  });

  it.each([
    [400, "bad_request"],
    [401, "unauthorized"],
    [403, "forbidden"],
    [404, "not_found"],
    [409, "conflict"],
    [413, "too_large"],
    [429, "rate_limited"],
    [500, "internal"],
    [502, "unavailable"],
    [503, "unavailable"],
    [504, "unavailable"],
    [507, "storage_full"],
    [418, "bad_request"],
    [599, "internal"],
  ] as const)("falls back to the HTTP status when the body isn't JSON: %i → %s", async (status, code) => {
    respond = () => new Response("<html>proxy error</html>", { status });
    const e = await caught(api.config());
    expect(e.status).toBe(status);
    expect(e.code).toBe(code);
    expect(e.message).toBe(`Request failed (${status})`);
  });

  it("keeps the fallback code when the JSON body has only a message", async () => {
    respond = () => Response.json({ error: "slow down" }, { status: 429 });
    expect(await caught(api.createSecret({} as never))).toMatchObject({ code: "rate_limited", message: "slow down" });
  });

  it("maps a failed fetch (offline, DNS, CORS) to a friendly network error", async () => {
    respond = () => Promise.reject(new TypeError("Failed to fetch"));
    const e = await caught(api.config());
    expect(e).toMatchObject({ status: 0, code: "network" });
    expect(e.message).toMatch(/Can't reach the server/);
  });

  it("logout swallows network errors and sends the CSRF header", async () => {
    respond = () => Promise.reject(new TypeError("offline"));
    await expect(api.logout("/auth/logout")).resolves.toEqual({ redirect: "/", revoked: null });
    expect(headersOf(calls[0]!).get("X-Hush-Client")).toBe("1");
    expect(calls[0]!.init.method).toBe("POST");
    expect(calls[0]!.init.redirect).toBe("manual");
  });

  it.each([
    ["https://idp.example/end?x=1", "https://idp.example/end?x=1"],
    ["/", "/"],
    ["/goodbye", "/goodbye"],
    ["//evil.example/", "/"],
    ["/\t/evil.example", "/"],
    ["/\n/evil.example", "/"],
    ["/\\evil.example", "/"],
    ["\\\\evil.example", "/"],
    ["javascript:alert(1)", "/"],
    ["data:text/html,x", "/"],
    ["https://user:pw@idp.example/", "/"],
    [42, "/"],
  ])("logout follows a JSON redirect %j only when it is safe", async (redirect, want) => {
    respond = () => Promise.resolve(Response.json({ redirect }));
    await expect(api.logout("/auth/logout")).resolves.toEqual({ redirect: want, revoked: null });
    expect(headersOf(calls[0]!).get("Accept")).toBe("application/json");
  });

  it.each([
    [{ redirect: "/", revoked: true }, true],
    [{ redirect: "/", revoked: false }, false],
    [{ redirect: "/" }, null],
    [{ redirect: "/", revoked: "no" }, null],
  ])("logout reports whether the server revoked the session: %j", async (body, revoked) => {
    respond = () => Promise.resolve(Response.json(body));
    await expect(api.logout("/auth/logout")).resolves.toEqual({ redirect: "/", revoked });
  });
});

describe("downloadEncrypted", () => {
  it("sends the download token as a header and returns the body stream", async () => {
    respond = () => new Response(new Uint8Array([1, 2, 3]));
    const stream = await downloadEncrypted("/api/secrets/abc/file", "dl-token");
    expect(calls[0]!.url).toBe("/api/secrets/abc/file");
    expect(headersOf(calls[0]!).get("X-Download-Token")).toBe("dl-token");
    expect(new Uint8Array(await new Response(stream).arrayBuffer())).toEqual(new Uint8Array([1, 2, 3]));
  });

  it("sends no token header when there is none", async () => {
    respond = () => new Response(new Uint8Array([1]));
    await downloadEncrypted("/f", null);
    expect(headersOf(calls[0]!).get("X-Download-Token")).toBeNull();
  });

  it("maps HTTP and network failures", async () => {
    respond = () => Response.json({ error: "file not found or link already used", code: "not_found" }, { status: 404 });
    expect(await caught(downloadEncrypted("/f", "t"))).toMatchObject({ code: "not_found" });
    respond = () => Promise.reject(new TypeError("reset"));
    expect((await caught(downloadEncrypted("/f", "t"))).message).toMatch(/download was interrupted/);
  });
});

describe("uploadFile (XHR)", () => {
  class FakeXHR {
    static last: FakeXHR;
    static outcome: { status: number; body?: string } | "network" = { status: 204 };
    method = "";
    url = "";
    headers: Record<string, string> = {};
    status = 0;
    responseText = "";
    upload: { onprogress?: (e: { loaded: number; total: number; lengthComputable: boolean }) => void; onload?: () => void } = {};
    onabort?: () => void;
    ontimeout?: () => void;
    getResponseHeader(_name: string): string | null {
      return null;
    }
    getAllResponseHeaders() {
      return "";
    }
    abort() {
      this.onabort?.();
    }
    onload?: () => void;
    onerror?: () => void;
    sent: unknown;
    constructor() {
      FakeXHR.last = this;
    }
    open(m: string, u: string) {
      this.method = m;
      this.url = u;
    }
    setRequestHeader(k: string, v: string) {
      this.headers[k] = v;
    }
    send(body: unknown) {
      this.sent = body;
      queueMicrotask(() => {
        this.upload.onprogress?.({ loaded: 5, total: 10, lengthComputable: true });
        this.upload.onprogress?.({ loaded: 10, total: 0, lengthComputable: false });
        this.upload.onload?.();
        const o = FakeXHR.outcome;
        if (o === "network") return this.onerror?.();
        this.status = o.status;
        this.responseText = o.body ?? "";
        this.onload?.();
      });
    }
  }
  beforeEach(() => {
    vi.stubGlobal("XMLHttpRequest", FakeXHR);
    FakeXHR.outcome = { status: 204 };
  });

  it("PUTs the blob with CSRF, upload token and octet-stream headers, reporting progress", async () => {
    const blob = new Blob([new Uint8Array(10)]);
    const progress: [number, number][] = [];
    await uploadFile("id/x", "up-token", blob, (d, t) => progress.push([d, t]));
    const x = FakeXHR.last;
    expect(x.method).toBe("PUT");
    expect(x.url).toBe("/api/secrets/id%2Fx/file");
    expect(x.headers).toEqual({ "X-Hush-Client": "1", "X-Upload-Token": "up-token", "Content-Type": "application/octet-stream" });
    expect(x.sent).toBe(blob);
    expect(progress).toEqual([[5, 10], [10, 10]]); // falls back to blob.size when not computable
  });

  it("maps JSON and non-JSON error responses", async () => {
    FakeXHR.outcome = { status: 413, body: JSON.stringify({ error: "file too large", code: "too_large" }) };
    expect(await caught(uploadFile("i", "t", new Blob([])))).toMatchObject({ status: 413, code: "too_large", message: "file too large" });
    FakeXHR.outcome = { status: 409, body: "nope" };
    expect(await caught(uploadFile("i", "t", new Blob([])))).toMatchObject({ code: "conflict", message: "Request failed (409)" });
  });

  it("maps a dropped connection to a network error", async () => {
    FakeXHR.outcome = "network";
    expect(await caught(uploadFile("i", "t", new Blob([])))).toMatchObject({ status: 0, code: "network" });
  });
});

describe("safeRedirect (W5 item 2)", () => {
  const origin = "https://hush.example";
  it.each([
    ["/", true],
    ["/goodbye?x=1", true],
    ["https://idp.example/logout?client_id=a", true],
    ["http://localhost:9000/end", true],
    ["https://hush.example/x", true],
    ["//evil.example/", false],
    ["/\t/evil.example", false],
    ["/\r\n/evil.example", false],
    ["\t//evil.example", false],
    ["/\u0000/x", false],
    ["/\u007f", false],
    ["/\\evil.example", false],
    ["https://idp.example\\@evil.example/", false],
    ["javascript:alert(1)", false],
    ["JaVaScRiPt:alert(1)", false],
    ["data:text/html,<script>", false],
    ["ftp://idp.example/", false],
    ["https://user:pw@idp.example/", false],
    ["", false],
  ])("%j → %s", (url, ok) => {
    expect(safeRedirect(url, origin)).toBe(ok);
  });
});

async function rejectsShape(p: Promise<unknown>) {
  const e = await p.then(() => null, (x: unknown) => x);
  expect(e).toBeInstanceOf(UiError);
  expect((e as UiError).key).toBe("validation.unexpectedResponse");
}

describe("response validation (W5 item 8)", () => {
  it("accepts well-formed answers", async () => {
    await expect(api.config()).resolves.toMatchObject({ appName: "Hush" });
    await expect(api.secretStatus("x")).resolves.toMatchObject({ ready: true });
    await expect(api.openSecret("x")).resolves.toMatchObject({ ciphertext: "AQA" });
    await expect(api.receipt("t")).resolves.toMatchObject({ status: "pending" });
    await expect(api.getRequest("r", "t")).resolves.toMatchObject({ status: "open" });
    await expect(api.requestResponse("r", "m")).resolves.toMatchObject({ status: "open" });
  });

  it("tolerates what older servers omit (policy, ui, timeouts, prefetchSecret, optional flags)", async () => {
    const { policy: _p, ui: _u, linksUrl: _l, ...old } = VALID.config as Record<string, unknown>;
    respond = () => Response.json(old);
    await expect(api.config()).resolves.toMatchObject({ appName: "Hush" });
    respond = () => Response.json({ ...(VALID.open as object), downloadToken: undefined, passwordProtected: undefined });
    await expect(api.openSecret("x")).resolves.toBeTruthy();
  });

  it.each([
    ["an HTML page", () => new Response("<html>login</html>", { status: 200 })],
    ["null", () => Response.json(null)],
    ["an array", () => Response.json([])],
  ])("refuses %s as a config", async (_what, r) => {
    respond = r;
    // A non-JSON 200 body (a proxy's login page) is reported as an unexpected answer, not a crash.
    await rejectsShape(api.config());
  });

  it.each([
    ["config without limits", "config", (v: Record<string, unknown>) => ({ ...v, limits: undefined })],
    ["config with string maxFileBytes", "config", (v: Record<string, unknown>) => ({ ...v, limits: { ...(v.limits as object), maxFileBytes: "big" } })],
    ["config with expiries not numbers", "config", (v: Record<string, unknown>) => ({ ...v, limits: { ...(v.limits as object), expiries: ["1h"] } })],
    ["config with a negative maxSecretBytesSignedIn", "config", (v: Record<string, unknown>) => ({ ...v, limits: { ...(v.limits as object), maxSecretBytesSignedIn: -1 } })],
    ["config with a user lacking email", "config", (v: Record<string, unknown>) => ({ ...v, user: { name: "x" } })],
    ["status with a negative fileSize", "status", (v: Record<string, unknown>) => ({ ...v, fileSize: -1 })],
    ["status without ready", "status", (v: Record<string, unknown>) => ({ ...v, ready: undefined })],
    ["open without ciphertext", "open", (v: Record<string, unknown>) => ({ ...v, ciphertext: 5 })],
    ["open with a non-string downloadUrl", "open", (v: Record<string, unknown>) => ({ ...v, downloadUrl: {} })],
    ["receipt with an unknown status", "receipt", (v: Record<string, unknown>) => ({ ...v, status: "hacked" })],
    ["receipt with fractional views", "receipt", (v: Record<string, unknown>) => ({ ...v, views: 1.5 })],
    ["request with a numeric publicKey", "request", (v: Record<string, unknown>) => ({ ...v, publicKey: 1 })],
    ["request response with a bad status", "response", (v: Record<string, unknown>) => ({ ...v, status: 3 })],
  ])("refuses %s", async (_what, which, mutate) => {
    respond = () => Response.json(mutate(VALID[which] as Record<string, unknown>));
    const call = {
      config: () => api.config(),
      status: () => api.secretStatus("x"),
      open: () => api.openSecret("x"),
      receipt: () => api.receipt("t"),
      request: () => api.getRequest("r", "t"),
      response: () => api.requestResponse("r", "m"),
    }[which]!;
    await rejectsShape(call());
  });
});
