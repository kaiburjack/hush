/**
 * A separately hosted UI (README "Hosting the UI separately"): the runtime /config.json, the API
 * base every call is made against, credentials, downloads and sign-out.
 */
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { ApiError, api, downloadEncrypted, loadRuntimeConfig, resetRuntimeConfig, uploadFile } from "./api";
import { UiError } from "./i18n/errors";
import { apiBase, apiOrigin, apiUrl, credentialsFor, isLoopbackHost, parseApiUrl, setApiBase } from "./lib/apiBase";
import { safeDownloadPath } from "./lib/validate";
import { testConfig } from "./test/server";

const API = "https://api.example.com";
// In node there is no location: the page's origin is http://localhost (lib/validate pageOrigin).
const PAGE = "http://localhost";

type Call = { url: string; init: RequestInit };
let calls: Call[];
let runtime: () => Response;

const json = (body: unknown, status = 200) => Response.json(body, { status });

beforeEach(() => {
  resetRuntimeConfig();
  calls = [];
  runtime = () => json({ error: "not found" }, 404);
  vi.stubGlobal(
    "fetch",
    vi.fn(async (url: string, init: RequestInit = {}) => {
      calls.push({ url, init });
      if (url === "/config.json") return runtime();
      if (url === "/api/config") return json(testConfig());
      if (url.endsWith("/api/config")) return json(testConfig({ appName: "Remote" }));
      if (url.endsWith("/file")) return new Response(new Uint8Array(4));
      if (url.endsWith("/auth/logout")) return json({ redirect: "https://ui.example.com/", revoked: true });
      return json({ id: "x", oneTime: true, hasFile: false, fileSize: 0, passwordProtected: false, expiresAt: "2030-01-01T00:00:00Z", ready: true });
    }),
  );
});
afterEach(() => {
  vi.unstubAllGlobals();
  resetRuntimeConfig();
});

describe("parseApiUrl", () => {
  it.each([
    ["https://api.example.com", "https://api.example.com"],
    ["https://api.example.com/", "https://api.example.com"],
    ["https://API.Example.com:8443", "https://api.example.com:8443"],
    ["https://api.example.com:443/", "https://api.example.com"],
    // Plain http only for loopback, like the server's allowed origins.
    ["http://localhost:1337", "http://localhost:1337"],
    ["http://127.0.0.1:1337/", "http://127.0.0.1:1337"],
    ["http://127.8.9.10", "http://127.8.9.10"],
    ["http://[::1]:1337", "http://[::1]:1337"],
  ])("accepts %s", (raw, want) => {
    expect(parseApiUrl(raw)).toBe(want);
  });

  it.each([
    ["http://api.example.com", "plain http to a non-loopback host"],
    ["http://localhost.evil.com", "a look-alike of localhost"],
    ["http://127.0.0.1.nip.io", "a DNS name that starts like loopback"],
    ["https://api.example.com/hush", "a path: the API is served at its root"],
    ["https://api.example.com/api/", "a path"],
    ["https://api.example.com?x=1", "a query"],
    ["https://api.example.com/?", "an empty query"],
    ["https://api.example.com#x", "a fragment"],
    ["https://user:pw@api.example.com", "user info"],
    ["//api.example.com", "a scheme-relative URL"],
    ["/api", "a relative URL"],
    ["api.example.com", "no scheme"],
    ["javascript:alert(1)", "another scheme"],
    ["data:text/plain,x", "another scheme"],
    ["ftp://api.example.com", "another scheme"],
    [" https://api.example.com", "surrounding space"],
    ["https://api.example.com\t", "a control character"],
    ["https://api.exa\nmple.com", "a newline (browsers would drop it)"],
    ["https:\\\\api.example.com", "backslashes"],
    ["", "empty"],
    [42, "not a string"],
    [{ href: "https://api.example.com" }, "an object"],
  ])("refuses %s (%s)", (raw: unknown, _why: string) => {
    expect(parseApiUrl(raw)).toBeNull();
  });

  it("loopback means localhost, 127.0.0.0/8 and ::1 only", () => {
    expect(isLoopbackHost("localhost")).toBe(true);
    expect(isLoopbackHost("127.255.255.255")).toBe(true);
    expect(isLoopbackHost("[::1]")).toBe(true);
    expect(isLoopbackHost("128.0.0.1")).toBe(false);
    expect(isLoopbackHost("127.0.0.256")).toBe(false);
    expect(isLoopbackHost("foo.localhost")).toBe(false);
  });
});

describe("API base and credentials", () => {
  it("same-origin mode: paths stay relative, credentials same-origin", () => {
    expect(apiBase()).toBe("");
    expect(apiUrl("/api/config")).toBe("/api/config");
    expect(apiOrigin()).toBe(PAGE);
    expect(credentialsFor("/api/config")).toBe("same-origin");
    expect(credentialsFor(`${API}/api/config`)).toBe("same-origin");
  });

  it("an API on another origin: absolute URLs, credentials only for that origin", () => {
    setApiBase(API, PAGE);
    expect(apiUrl("/api/config")).toBe(`${API}/api/config`);
    expect(apiOrigin()).toBe(API);
    expect(credentialsFor(`${API}/auth/logout`)).toBe("include");
    expect(credentialsFor("https://idp.example.com/logout")).toBe("same-origin");
    expect(credentialsFor("https://api.example.com.evil.test/x")).toBe("same-origin");
    expect(credentialsFor("/config.json")).toBe("same-origin");
  });

  it("an apiUrl naming the page's own origin is same-origin mode", () => {
    setApiBase(PAGE, PAGE);
    expect(apiBase()).toBe("");
    expect(credentialsFor(`${PAGE}/api/config`)).toBe("same-origin");
  });
});

describe("runtime config (/config.json)", () => {
  it("missing (404): same-origin mode, /api/config from the page's origin", async () => {
    const cfg = await api.config();
    expect(cfg.appName).toBe("Hush");
    expect(apiBase()).toBe("");
    const urls = calls.map((c) => c.url);
    expect(urls).toEqual(expect.arrayContaining(["/config.json", "/api/config"]));
    expect(urls).toHaveLength(2); // read in parallel: no extra round trip
    const rc = calls.find((c) => c.url === "/config.json")!;
    expect(rc.init.cache).toBe("no-store");
    expect(rc.init.credentials).toBe("same-origin");
    for (const c of calls) expect(c.init.credentials).toBe("same-origin");
  });

  it.each([
    ["no apiUrl", () => json({})],
    ["apiUrl null", () => json({ apiUrl: null })],
    ["apiUrl empty", () => json({ apiUrl: "" })],
    ["410", () => json({}, 410)],
    ["a static host's SPA fallback page", () => new Response("<!doctype html><title>x</title>", { headers: { "Content-Type": "text/html" } })],
  ])("%s: same-origin mode", async (_, answer) => {
    runtime = answer;
    await api.config();
    expect(apiBase()).toBe("");
    expect(calls.filter((c) => c.url !== "/config.json").every((c) => c.url === "/api/config")).toBe(true);
  });

  it("apiUrl: every call goes there with credentials; the same-origin guess is dropped", async () => {
    runtime = () => json({ apiUrl: `${API}/` });
    // The answer of the early same-origin request (started alongside /config.json) is never used.
    expect((await api.config()).appName).toBe("Remote");
    expect(apiBase()).toBe(API);
    const remote = calls.filter((c) => new URL(c.url, "http://localhost").origin === API);
    expect(remote.map((c) => c.url)).toEqual([`${API}/api/config`]);
    expect(remote[0]!.init.credentials).toBe("include");
    expect(remote[0]!.init.referrerPolicy).toBe("no-referrer");

    calls = [];
    await api.secretStatus("abc");
    await api.openSecret("abc").catch(() => undefined);
    expect(calls.map((c) => c.url)).toEqual([`${API}/api/secrets/abc`, `${API}/api/secrets/abc/open`]);
    for (const c of calls) expect(c.init.credentials).toBe("include");
    expect(new Headers(calls[1]!.init.headers as HeadersInit).get("X-Hush-Client")).toBe("1");
  });

  it("is read once; later config loads go straight to the API", async () => {
    runtime = () => json({ apiUrl: API });
    await api.config();
    calls = [];
    await api.config();
    expect(calls.map((c) => c.url)).toEqual([`${API}/api/config`]);
  });

  it.each([
    ["http to a remote host", { apiUrl: "http://api.example.com" }],
    ["a path", { apiUrl: "https://api.example.com/hush" }],
    ["not a string", { apiUrl: ["https://api.example.com"] }],
    ["javascript:", { apiUrl: "javascript:alert(1)" }],
    ["not an object", ["https://api.example.com"]],
  ])("an invalid apiUrl (%s) fails closed, without calling anything", async (_, body) => {
    runtime = () => json(body);
    const e = await api.config().then(() => null, (x: unknown) => x);
    expect(e).toBeInstanceOf(UiError);
    expect((e as UiError).key).toBe("boot.badRuntimeConfig");
    expect(apiBase()).toBe("");
    expect(calls.some((c) => /(^|\.)example\.com$/.test(new URL(c.url, "http://localhost").hostname))).toBe(false);
  });

  it("broken JSON fails closed", async () => {
    runtime = () => new Response("{nope", { headers: { "Content-Type": "application/json" } });
    await expect(loadRuntimeConfig()).rejects.toMatchObject({ key: "boot.badRuntimeConfig" });
  });

  it("a failure isn't remembered: trying again reads the file again", async () => {
    runtime = () => json({ error: "boom" }, 500);
    await expect(loadRuntimeConfig()).rejects.toBeInstanceOf(ApiError);
    runtime = () => json({ apiUrl: API });
    await loadRuntimeConfig();
    expect(apiBase()).toBe(API);
    expect(calls.filter((c) => c.url === "/config.json")).toHaveLength(2);
  });
});

describe("transfers and sign-out against a separate API", () => {
  beforeEach(() => setApiBase(API, PAGE));

  it("downloads: only the API's origin is accepted, and fetched with credentials", async () => {
    expect(safeDownloadPath("/api/secrets/abc/file", API)).toBe("/api/secrets/abc/file");
    expect(safeDownloadPath(`${API}/api/secrets/abc/file`, API)).toBe("/api/secrets/abc/file");
    // Not the page's own origin, nor anything else.
    expect(safeDownloadPath(`${PAGE}/api/secrets/abc/file`, API)).toBeNull();
    expect(safeDownloadPath("https://api.example.com.evil.test/api/secrets/abc/file", API)).toBeNull();
    expect(safeDownloadPath("http://api.example.com/api/secrets/abc/file", API)).toBeNull();
    expect(safeDownloadPath("//evil.test/api/secrets/abc/file", API)).toBeNull();

    const body = await downloadEncrypted(apiUrl("/api/secrets/abc/file"), "dl");
    await body.cancel();
    expect(calls[0]!.url).toBe(`${API}/api/secrets/abc/file`);
    expect(calls[0]!.init.credentials).toBe("include");
    expect(calls[0]!.init.referrerPolicy).toBe("no-referrer");
  });

  it("uploads go to the API with withCredentials", async () => {
    const opened: string[] = [];
    let xhr: { withCredentials: boolean; onload: (() => void) | null; status: number } | null = null;
    class FakeXHR {
      withCredentials = false;
      upload = { onprogress: null, onload: null };
      onload: (() => void) | null = null;
      status = 0;
      responseText = "";
      open(_m: string, url: string) {
        opened.push(url);
      }
      setRequestHeader() {}
      getResponseHeader() {
        return null;
      }
      getAllResponseHeaders() {
        return "";
      }
      send() {
        xhr = this;
        queueMicrotask(() => {
          this.status = 204;
          this.onload?.();
        });
      }
      abort() {}
    }
    vi.stubGlobal("XMLHttpRequest", FakeXHR);
    await uploadFile("abc", "upl", new Blob([new Uint8Array(4)]));
    expect(opened).toEqual([`${API}/api/secrets/abc/file`]);
    expect(xhr!.withCredentials).toBe(true);
  });

  it("sign-out posts to the given (absolute) logout URL with credentials and follows its redirect", async () => {
    const r = await api.logout(`${API}/auth/logout`);
    expect(r).toEqual({ redirect: "https://ui.example.com/", revoked: true });
    expect(calls[0]!.init.credentials).toBe("include");
    expect(calls[0]!.init.method).toBe("POST");
  });
});
