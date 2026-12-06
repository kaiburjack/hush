/**
 * W1 network robustness: timeouts (API deadline, transfer stall watchdogs), cancellation, the
 * retry matrix (idempotent GETs only), Retry-After parsing and the new error codes.
 */
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import {
  API_GRACE_MS,
  ApiError,
  DEFAULT_TIMEOUTS,
  MAX_RETRIES,
  TRANSFER_GRACE_MS,
  api,
  apiDeadlineMs,
  downloadEncrypted,
  loadRuntimeConfig,
  parseRetryAfter,
  resetRuntimeConfig,
  retryDelay,
  setTimeouts,
  transferIdleMs,
  uploadFile,
} from "./api";

type FetchArgs = [string, RequestInit | undefined];
let calls: FetchArgs[];

/** Each call takes the next answer; a function answer can inspect the request. */
function stubFetch(...answers: (Response | Error | "hang" | ((init?: RequestInit) => Response | Promise<Response>))[]) {
  calls = [];
  vi.stubGlobal(
    "fetch",
    vi.fn((url: string, init?: RequestInit) => {
      calls.push([url, init]);
      const a = answers.length > 1 ? answers.shift()! : answers[0]!;
      if (a === "hang") {
        // Like a real fetch to a hung server: settles only when aborted.
        return new Promise((_, reject) => {
          init?.signal?.addEventListener("abort", () => reject(new DOMException("aborted", "AbortError")));
        });
      }
      if (a instanceof Error) return Promise.reject(a);
      if (typeof a === "function") return Promise.resolve(a(init));
      return Promise.resolve(a.clone());
    }),
  );
}

const json = (body: unknown, status = 200, headers: Record<string, string> = {}) =>
  new Response(JSON.stringify(body), { status, headers: { "Content-Type": "application/json", ...headers } });
const STATUS = { id: "abc", oneTime: true, hasFile: false, fileSize: 0, passwordProtected: false, expiresAt: "2026-12-06T00:00:00Z", ready: true };
const ok = () => json(STATUS);
const err = (status: number, code?: string, headers: Record<string, string> = {}) =>
  json({ error: "server English that must never be shown", ...(code ? { code } : {}) }, status, headers);

async function settle<T>(p: Promise<T>): Promise<{ ok: T } | { error: unknown }> {
  return p.then(
    (ok) => ({ ok }),
    (error: unknown) => ({ error }),
  );
}

beforeEach(() => {
  vi.useFakeTimers();
  setTimeouts(null);
  resetRuntimeConfig();
});
afterEach(() => {
  vi.useRealTimers();
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
});

describe("Retry-After parsing", () => {
  const now = Date.parse("2026-12-05T12:00:00Z");
  it.each([
    ["12", 12],
    ["0", 0],
    [" 7 ", 7],
    ["Sat, 05 Dec 2026 12:00:30 GMT", 30],
    ["Sat, 05 Dec 2026 11:59:00 GMT", 0], // in the past: retry now
    ["", null],
    ["soon", null],
    ["-5", null],
    ["1.5", null],
  ])("%j → %s", (v, want) => {
    expect(parseRetryAfter(v, now)).toBe(want);
  });
  it("absent header", () => {
    expect(parseRetryAfter(null)).toBeNull();
    expect(parseRetryAfter(undefined)).toBeNull();
  });
});

describe("retry delay (full jitter, base 300 ms, cap 4 s)", () => {
  it("is random in [0, min(cap, base·2^n))", () => {
    expect(retryDelay(0, null, () => 0)).toBe(0);
    expect(retryDelay(0, null, () => 0.999)).toBeCloseTo(299.7);
    expect(retryDelay(1, null, () => 0.5)).toBe(300);
    expect(retryDelay(10, null, () => 1)).toBe(4000);
  });
  it("never retries sooner than Retry-After", () => {
    expect(retryDelay(0, 12, () => 0.5)).toBe(12_000);
    expect(retryDelay(5, 1, () => 1)).toBe(4000);
  });
  it("gives up when Retry-After is over 30 s", () => {
    expect(retryDelay(0, 30, () => 0)).toBe(30_000);
    expect(retryDelay(0, 31, () => 0)).toBeNull();
  });
});

describe("timeouts from /api/config", () => {
  it("defaults to 90 s / 60 s plus the client grace", () => {
    expect(apiDeadlineMs()).toBe(DEFAULT_TIMEOUTS.apiMs + API_GRACE_MS);
    expect(transferIdleMs()).toBe(DEFAULT_TIMEOUTS.transferIdleMs + TRANSFER_GRACE_MS);
    expect(apiDeadlineMs()).toBe(105_000);
    expect(transferIdleMs()).toBe(90_000);
  });
  it("adopts server values and ignores nonsense", () => {
    setTimeouts({ apiMs: 5000, transferIdleMs: 2000 });
    expect(apiDeadlineMs()).toBe(20_000);
    expect(transferIdleMs()).toBe(32_000);
    setTimeouts({ apiMs: -1, transferIdleMs: Number.NaN });
    expect(apiDeadlineMs()).toBe(105_000);
    expect(transferIdleMs()).toBe(90_000);
    setTimeouts({ apiMs: "9" as unknown as number });
    expect(apiDeadlineMs()).toBe(105_000);
  });
});

describe("API deadline", () => {
  it("aborts a hung call after apiMs + 15 s with a timeout error", async () => {
    setTimeouts({ apiMs: 1000 });
    stubFetch("hang");
    const p = settle(api.openSecret("abc"));
    await vi.advanceTimersByTimeAsync(15_999);
    expect(calls).toHaveLength(1);
    await vi.advanceTimersByTimeAsync(2);
    const r = await p;
    expect("error" in r && r.error).toBeInstanceOf(ApiError);
    expect((r as { error: ApiError }).error.code).toBe("timeout");
    // The fetch got an AbortSignal that is now aborted.
    expect(calls[0]![1]!.signal!.aborted).toBe(true);
  });

  it("does not retry a timed-out GET (the user gets the retry button instead)", async () => {
    setTimeouts({ apiMs: 1000 });
    stubFetch("hang");
    const p = settle(api.secretStatus("abc"));
    await vi.advanceTimersByTimeAsync(16_001);
    expect(((await p) as { error: ApiError }).error.code).toBe("timeout");
    expect(calls).toHaveLength(1);
  });

  it("answers within the deadline are fine", async () => {
    stubFetch(ok());
    await expect(api.secretStatus("abc")).resolves.toMatchObject({ id: "abc" });
  });
});

describe("retry matrix", () => {
  it.each([
    ["network error", new TypeError("Failed to fetch")],
    ["429", err(429, "rate_limited")],
    ["502", new Response("bad gateway", { status: 502 })],
    ["503", err(503)],
    ["504", new Response("", { status: 504 })],
  ])("retries an idempotent GET after a %s", async (_, first) => {
    stubFetch(first as Response | Error, ok());
    const p = api.secretStatus("abc");
    await vi.advanceTimersByTimeAsync(5000);
    await expect(p).resolves.toMatchObject({ id: "abc" });
    expect(calls).toHaveLength(2);
  });

  it(`gives up after ${MAX_RETRIES} retries`, async () => {
    stubFetch(json({ error: "no such file" }, 404));
    await loadRuntimeConfig(); // same-origin mode: config() then makes exactly one call per attempt
    stubFetch(err(503, "unavailable"));
    const p = settle(api.config());
    await vi.advanceTimersByTimeAsync(20_000);
    const r = (await p) as { error: ApiError };
    expect(r.error.code).toBe("unavailable");
    expect(calls).toHaveLength(1 + MAX_RETRIES);
  });

  it.each([
    ["400", err(400, "bad_request")],
    ["401", err(401, "unauthorized")],
    ["404", err(404, "not_found")],
    ["500", err(500, "internal")],
  ])("does not retry a GET after a %s", async (_, res) => {
    stubFetch(res, json({}));
    const p = settle(api.receipt("tok"));
    await vi.advanceTimersByTimeAsync(10_000);
    expect("error" in (await p)).toBe(true);
    expect(calls).toHaveLength(1);
  });

  it("honours Retry-After (seconds) before retrying", async () => {
    stubFetch(err(429, "rate_limited", { "Retry-After": "3" }), ok());
    const p = api.secretStatus("abc");
    await vi.advanceTimersByTimeAsync(2_900);
    expect(calls).toHaveLength(1);
    await vi.advanceTimersByTimeAsync(200);
    await expect(p).resolves.toMatchObject({ id: "abc" });
    expect(calls).toHaveLength(2);
  });

  it("honours Retry-After as an HTTP date", async () => {
    vi.setSystemTime(Date.parse("2026-12-05T12:00:00Z"));
    stubFetch(err(503, undefined, { "Retry-After": "Sat, 05 Dec 2026 12:00:05 GMT" }), ok());
    const p = api.secretStatus("abc");
    await vi.advanceTimersByTimeAsync(4_900);
    expect(calls).toHaveLength(1);
    await vi.advanceTimersByTimeAsync(200);
    await expect(p).resolves.toMatchObject({ id: "abc" });
  });

  it("never retries a quota error (429 quota_exceeded): waiting won't help", async () => {
    stubFetch(err(429, "quota_exceeded"), ok());
    const r = (await settle(api.secretStatus("abc"))) as { error: ApiError };
    expect(r.error.code).toBe("quota_exceeded");
    expect(calls).toHaveLength(1);
  });

  it("surfaces a long Retry-After instead of waiting it out", async () => {
    stubFetch(err(429, "rate_limited", { "Retry-After": "120" }), ok());
    const r = (await settle(api.secretStatus("abc"))) as { error: ApiError };
    expect(r.error.code).toBe("rate_limited");
    expect(r.error.retryAfter).toBe(120);
    expect(calls).toHaveLength(1);
  });

  const nonIdempotent: [string, () => Promise<unknown>][] = [
    ["create secret", () => api.createSecret({ ciphertext: "x", expiresIn: 60, oneTime: true, passwordProtected: false, hasFile: false, fileSize: 0 })],
    ["open (burns one-time secrets)", () => api.openSecret("abc")],
    ["request code", () => api.requestCode("abc", "a@b.example")],
    ["verify code", () => api.verifyCode("abc", "a@b.example", "123456")],
    ["create request", () => api.createRequest({ publicKey: "k", replyVerifier: "v", label: "", expiresIn: 60, responseExpiresIn: 60 })],
    ["replace request key (PUT)", () => api.replaceRequestKey("req_1", "tok", "k")],
    ["request reply", () => api.respondToRequest("req_1", "reply-token", { ciphertext: "c", ephemeralPublicKey: "e", hasFile: false, fileSize: 0 })],
    ["cancel request", () => api.cancelRequest("req_1", "tok")],
    ["revoke receipt", () => api.revokeReceipt("tok")],
    ["revoke my secret", () => api.revokeMySecret("abc")],
    ["cancel my request", () => api.cancelMyRequest("req_1")],
  ];
  describe.each([
    ["network error", () => new TypeError("Failed to fetch")],
    ["503", () => err(503, "unavailable")],
    ["429", () => err(429, "rate_limited", { "Retry-After": "1" })],
    ["504", () => new Response("", { status: 504 })],
  ])("never retries non-idempotent calls after a %s", (_, make) => {
    it.each(nonIdempotent)("%s", async (_name, run) => {
      stubFetch(make(), json({}));
      const p = settle(run());
      await vi.advanceTimersByTimeAsync(10_000);
      expect("error" in (await p)).toBe(true);
      expect(calls).toHaveLength(1);
      expect(calls[0]![1]!.method).not.toBe("GET");
    });
  });
});

describe("error codes", () => {
  it.each([
    [err(503, "outcome_unknown"), "outcome_unknown", 503],
    [err(507), "storage_full", 507],
    [err(507, "insufficient_storage"), "storage_full", 507],
    [json({ status: "draining" }, 503), "unavailable", 503],
    // A proxy's codeless 502/503/504 on the (never retried) open: the server may have burned it (M8).
    [new Response("database unavailable", { status: 503 }), "outcome_unknown", 503],
    [new Response("<html>502 Bad Gateway</html>", { status: 502 }), "outcome_unknown", 502],
    [new Response("<html>504 Gateway Time-out</html>", { status: 504 }), "outcome_unknown", 504],
    [err(503, "unavailable"), "unavailable", 503],
    [err(408, "too_slow"), "too_slow", 408],
    [err(408), "too_slow", 408],
    [err(429, "quota_exceeded"), "quota_exceeded", 429],
    [err(412, "key_changed"), "key_changed", 412],
    [err(409, "already_uploaded"), "already_uploaded", 409],
    [err(409, "upload_in_progress", { "Retry-After": "2" }), "upload_in_progress", 409],
    [err(409, "something_new"), "conflict", 409],
    [err(418), "bad_request", 418],
    [err(599), "internal", 599],
  ])("%#: maps to %s", async (res, code, status) => {
    stubFetch(res);
    const r = (await settle(api.openSecret("abc"))) as { error: ApiError };
    expect(r.error).toBeInstanceOf(ApiError);
    expect(r.error.code).toBe(code);
    expect(r.error.status).toBe(status);
  });

  it("keeps Retry-After on the error for the countdown", async () => {
    stubFetch(err(429, "rate_limited", { "Retry-After": "12" }));
    const r = (await settle(api.createSecret({ ciphertext: "x", expiresIn: 60, oneTime: true, passwordProtected: false, hasFile: false, fileSize: 0 }))) as {
      error: ApiError;
    };
    expect(r.error.retryAfter).toBe(12);
  });
});

describe("logout", () => {
  it("gives up after the API deadline and goes home", async () => {
    setTimeouts({ apiMs: 1000 });
    stubFetch("hang");
    const p = api.logout("/auth/logout");
    await vi.advanceTimersByTimeAsync(16_001);
    await expect(p).resolves.toEqual({ redirect: "/", revoked: null });
  });
});

/* ---------- Uploads: XHR with a progress watchdog ---------- */

class FakeXHR {
  static last: FakeXHR;
  upload: { onprogress: ((e: ProgressEvent) => void) | null; onload: (() => void) | null } = { onprogress: null, onload: null };
  onload: (() => void) | null = null;
  onerror: (() => void) | null = null;
  onabort: (() => void) | null = null;
  ontimeout: (() => void) | null = null;
  status = 0;
  responseText = "";
  aborted = false;
  sent = false;
  headers: Record<string, string> = {};
  responseHeaders: Record<string, string> = {};
  constructor() {
    FakeXHR.last = this;
  }
  open() {}
  setRequestHeader(k: string, v: string) {
    this.headers[k] = v;
  }
  getResponseHeader(k: string) {
    return this.responseHeaders[k] ?? null;
  }
  getAllResponseHeaders() {
    return Object.entries(this.responseHeaders)
      .map(([k, v]) => `${k.toLowerCase()}: ${v}\r\n`)
      .join("");
  }
  send() {
    this.sent = true;
  }
  abort() {
    this.aborted = true;
    this.onabort?.();
  }
  progress(loaded: number, total: number) {
    this.upload.onprogress?.({ loaded, total, lengthComputable: true } as ProgressEvent);
  }
  finishBody() {
    this.upload.onload?.();
  }
  respond(status: number, body = "", headers: Record<string, string> = {}) {
    this.status = status;
    this.responseText = body;
    this.responseHeaders = headers;
    this.onload?.();
  }
}

describe("uploadFile watchdog", () => {
  beforeEach(() => {
    vi.stubGlobal("XMLHttpRequest", FakeXHR);
    setTimeouts({ apiMs: 10_000, transferIdleMs: 10_000 }); // idle limit 40 s, API 25 s
  });
  const body = new Blob([new Uint8Array(1000)]);

  it("aborts an upload that makes no progress for transferIdleMs + 30 s", async () => {
    const p = settle(uploadFile("abc", "tok", body));
    FakeXHR.last.progress(100, 1000);
    await vi.advanceTimersByTimeAsync(39_999);
    expect(FakeXHR.last.aborted).toBe(false);
    await vi.advanceTimersByTimeAsync(2);
    expect(FakeXHR.last.aborted).toBe(true);
    expect(((await p) as { error: ApiError }).error.code).toBe("timeout");
  });

  it("never aborts a slow upload that keeps moving", async () => {
    const progress = vi.fn();
    const p = settle(uploadFile("abc", "tok", body, progress));
    // 10 minutes in total, one small step every 35 s (just under the 40 s idle limit).
    for (let i = 1; i <= 17; i++) {
      await vi.advanceTimersByTimeAsync(35_000);
      FakeXHR.last.progress(i * 50, 1000);
    }
    expect(FakeXHR.last.aborted).toBe(false);
    FakeXHR.last.finishBody();
    await vi.advanceTimersByTimeAsync(20_000); // the server takes a while to store it
    FakeXHR.last.respond(204);
    expect(await p).toEqual({ ok: undefined });
    expect(progress).toHaveBeenCalledTimes(17);
  });

  it("gives the server the API deadline to answer once every byte is sent", async () => {
    const p = settle(uploadFile("abc", "tok", body));
    FakeXHR.last.progress(1000, 1000);
    FakeXHR.last.finishBody();
    await vi.advanceTimersByTimeAsync(24_999);
    expect(FakeXHR.last.aborted).toBe(false);
    await vi.advanceTimersByTimeAsync(2);
    expect(FakeXHR.last.aborted).toBe(true);
    expect(((await p) as { error: ApiError }).error.code).toBe("timeout");
  });

  it("can be cancelled by the user", async () => {
    const ac = new AbortController();
    const p = settle(uploadFile("abc", "tok", body, undefined, { signal: ac.signal }));
    FakeXHR.last.progress(10, 1000);
    ac.abort();
    expect(FakeXHR.last.aborted).toBe(true);
    expect(((await p) as { error: ApiError }).error.code).toBe("cancelled");
  });

  it("maps server errors (507, Retry-After) and is never retried", async () => {
    const p = settle(uploadFile("abc", "tok", body));
    const xhr = FakeXHR.last;
    xhr.respond(507, JSON.stringify({ error: "disk full", code: "storage_full" }), { "Retry-After": "60" });
    const r = (await p) as { error: ApiError };
    expect(r.error.code).toBe("storage_full");
    expect(r.error.retryAfter).toBe(60);
    await vi.advanceTimersByTimeAsync(120_000);
    expect(FakeXHR.last).toBe(xhr); // no second XHR
  });
});

/* ---------- Downloads: stream watchdog ---------- */

/** A body whose chunks arrive when the test pushes them. */
function controlledBody() {
  let ctrl!: ReadableStreamDefaultController<Uint8Array>;
  const stream = new ReadableStream<Uint8Array>({ start: (c) => void (ctrl = c) });
  return { stream, push: (n: number) => ctrl.enqueue(new Uint8Array(n)), end: () => ctrl.close() };
}

async function drain(stream: ReadableStream<Uint8Array>): Promise<number> {
  let n = 0;
  const r = stream.getReader();
  for (;;) {
    const { done, value } = await r.read();
    if (done) return n;
    n += value.length;
  }
}

describe("downloadEncrypted watchdog", () => {
  beforeEach(() => setTimeouts({ transferIdleMs: 10_000 })); // idle limit 40 s

  it("fails a download that stalls mid-way and aborts the fetch", async () => {
    const body = controlledBody();
    stubFetch(new Response(body.stream, { status: 200 }));
    const stream = await downloadEncrypted("/api/secrets/abc/file", "tok");
    body.push(100);
    const p = settle(drain(stream));
    await vi.advanceTimersByTimeAsync(39_999);
    expect(calls[0]![1]!.signal!.aborted).toBe(false);
    await vi.advanceTimersByTimeAsync(2);
    expect(((await p) as { error: ApiError }).error.code).toBe("timeout");
    expect(calls[0]![1]!.signal!.aborted).toBe(true);
  });

  it("never aborts a slow download that keeps delivering", async () => {
    const body = controlledBody();
    stubFetch(new Response(body.stream, { status: 200 }));
    const stream = await downloadEncrypted("/api/secrets/abc/file", "tok");
    const p = drain(stream);
    for (let i = 0; i < 20; i++) {
      await vi.advanceTimersByTimeAsync(35_000);
      body.push(10);
    }
    body.end();
    await expect(p).resolves.toBe(200);
  });

  it("times out while waiting for the response headers", async () => {
    stubFetch("hang");
    const p = settle(downloadEncrypted("/api/secrets/abc/file", "tok"));
    await vi.advanceTimersByTimeAsync(40_001);
    expect(((await p) as { error: ApiError }).error.code).toBe("timeout");
  });

  it("can be cancelled by the user mid-stream", async () => {
    const body = controlledBody();
    stubFetch(new Response(body.stream, { status: 200 }));
    const ac = new AbortController();
    const stream = await downloadEncrypted("/api/secrets/abc/file", "tok", { signal: ac.signal });
    body.push(5);
    const p = settle(drain(stream));
    await vi.advanceTimersByTimeAsync(10);
    ac.abort();
    expect(((await p) as { error: ApiError }).error.code).toBe("cancelled");
  });

  it("is never retried (a one-time token is single-use)", async () => {
    stubFetch(err(503, "unavailable"), new Response("ok"));
    const r = (await settle(downloadEncrypted("/api/secrets/abc/file", "tok"))) as { error: ApiError };
    expect(r.error.code).toBe("unavailable");
    await vi.advanceTimersByTimeAsync(10_000);
    expect(calls).toHaveLength(1);
  });
});
