/**
 * The service worker's logic (src/sw/worker.ts) against an in-memory CacheStorage. That a real
 * browser installs it, answers offline and stores nothing else is checked in e2e/pwa.spec.ts.
 */
import { describe, expect, it, vi } from "vitest";
import { CACHE_PREFIX, activate, asset, install, page, route, type SwBuild } from "./worker";

const ORIGIN = "https://hush.example";
const BUILD: SwBuild = { cache: CACHE_PREFIX + "b2", assets: ["/assets/index-abc.js", "/assets/wordlist-def.txt"], offline: "/offline.html" };

/** A CacheStorage keeping requests by URL path. */
function memoryCaches(initial: Record<string, Record<string, Response>> = {}) {
  const store = new Map(Object.entries(initial).map(([k, v]) => [k, new Map(Object.entries(v))]));
  const key = (r: RequestInfo | URL) => new URL(typeof r === "object" && "url" in r ? r.url : String(r), ORIGIN).pathname;
  const open = (name: string) => {
    if (!store.has(name)) store.set(name, new Map());
    const c = store.get(name)!;
    return {
      addAll: vi.fn(async (urls: string[]) => {
        for (const u of urls) c.set(key(u), new Response(`file ${u}`));
      }),
      put: vi.fn(async (r: RequestInfo, res: Response) => void c.set(key(r), res)),
    };
  };
  const caches = {
    open: vi.fn(async (name: string) => open(name)),
    keys: async () => [...store.keys()],
    delete: vi.fn(async (name: string) => store.delete(name)),
    match: async (r: RequestInfo | URL, o?: { cacheName?: string }) => {
      // A copy each time, as a real cache gives (a body can be read once).
      for (const [name, c] of store) if (!o?.cacheName || o.cacheName === name) if (c.has(key(r))) return c.get(key(r))!.clone();
      return undefined;
    },
  };
  return { caches: caches as unknown as CacheStorage, store };
}

/** A request as the worker sees it (a navigation can't be constructed outside a browser). */
const req = (path: string, init: { method?: string; mode?: RequestMode; origin?: string } = {}) =>
  ({ url: (init.origin ?? ORIGIN) + path, method: init.method ?? "GET", mode: init.mode ?? "cors" }) as Request;

const html = (body: string) => new Response(body, { headers: { "Content-Type": "text/html; charset=utf-8" } });

describe("route", () => {
  it("answers this origin's page loads and this build's files; nothing else", () => {
    expect(route(BUILD, ORIGIN, req("/s/abc", { mode: "navigate" }))).toBe("page");
    expect(route(BUILD, ORIGIN, req("/auth/callback?code=x", { mode: "navigate" }))).toBe("page");
    expect(route(BUILD, ORIGIN, req("/assets/index-abc.js"))).toBe("asset");
    for (const r of [
      req("/api/secrets/abc"), // the API: never seen
      req("/api/config"),
      req("/assets/index-old.js"), // another build's file
      req("/favicon.svg"),
      req("/auth/callback", { method: "POST", mode: "navigate" }), // form posts
      req("/assets/index-abc.js", { method: "HEAD" }),
      req("/", { mode: "navigate", origin: "https://idp.example" }),
    ]) {
      expect(route(BUILD, ORIGIN, r), `${r.method} ${r.url}`).toBeNull();
    }
  });
});

describe("page", () => {
  it("uses the preloaded response, so the page is requested once", async () => {
    const { caches } = memoryCaches();
    const net = vi.fn();
    const res = await page(Promise.resolve(html("live")), req("/", { mode: "navigate" }), BUILD, caches, net);
    expect(await res.text()).toBe("live");
    expect(net).not.toHaveBeenCalled();
  });

  it("without preload: the network, errors and all", async () => {
    const { caches } = memoryCaches({ [BUILD.cache]: { "/offline.html": html("offline") } });
    const res = await page(undefined, req("/", { mode: "navigate" }), BUILD, caches, async () => new Response("down", { status: 503 }));
    expect(res.status).toBe(503);
    expect(await res.text()).toBe("down");
  });

  it("no connection: the offline page, or the browser's own error without one", async () => {
    const offline = memoryCaches({ [BUILD.cache]: { "/offline.html": html("offline") } });
    const fail = () => Promise.reject(new TypeError("Failed to fetch"));
    expect(await (await page(fail(), req("/s/x", { mode: "navigate" }), BUILD, offline.caches, fail)).text()).toBe("offline");
    expect(await (await page(undefined, req("/s/x", { mode: "navigate" }), BUILD, offline.caches, fail)).text()).toBe("offline");
    // Another build's offline page doesn't count (its CSP names that build's hashes).
    const other = memoryCaches({ [CACHE_PREFIX + "b1"]: { "/offline.html": html("old") } });
    await expect(page(fail(), req("/", { mode: "navigate" }), BUILD, other.caches, fail)).rejects.toThrow("Failed to fetch");
  });
});

describe("asset", () => {
  it("from this build's cache, else from the network", async () => {
    const { caches } = memoryCaches({ [BUILD.cache]: { "/assets/index-abc.js": new Response("cached") } });
    const net = vi.fn(async () => new Response("network"));
    expect(await (await asset(req("/assets/index-abc.js"), BUILD, caches, net)).text()).toBe("cached");
    expect(net).not.toHaveBeenCalled();
    expect(await (await asset(req("/assets/wordlist-def.txt"), BUILD, caches, net)).text()).toBe("network");
  });
});

describe("install and activate", () => {
  it("caches the build's files and an HTML offline page", async () => {
    const { caches, store } = memoryCaches();
    await install(BUILD, caches, async () => html("offline"));
    expect([...store.get(BUILD.cache)!.keys()].sort()).toEqual(["/assets/index-abc.js", "/assets/wordlist-def.txt", "/offline.html"]);
  });

  it("installs without an offline page (a server without one, or no HTML)", async () => {
    for (const offline of [
      () => Promise.reject(new TypeError("Failed to fetch")),
      async () => new Response("not found", { status: 404, headers: { "Content-Type": "text/plain" } }),
      async () => new Response("{}", { headers: { "Content-Type": "application/json" } }),
    ]) {
      const { caches, store } = memoryCaches();
      await install(BUILD, caches, offline);
      expect([...store.get(BUILD.cache)!.keys()].sort()).toEqual(["/assets/index-abc.js", "/assets/wordlist-def.txt"]);
    }
  });

  it("fails when a file can't be cached (the browser retries on a later page load)", async () => {
    const { caches } = memoryCaches();
    vi.spyOn(caches, "open").mockResolvedValueOnce({ addAll: () => Promise.reject(new TypeError("404")) } as unknown as Cache);
    await expect(install(BUILD, caches, async () => html(""))).rejects.toThrow("404");
  });

  it("turns navigation preload on and deletes only other builds' caches", async () => {
    const { caches, store } = memoryCaches({ [CACHE_PREFIX + "b1"]: {}, [BUILD.cache]: {}, "someone-else": {} });
    const enable = vi.fn(async () => undefined);
    await activate(BUILD, caches, { navigationPreload: { enable } as unknown as NavigationPreloadManager });
    expect(enable).toHaveBeenCalledOnce();
    expect([...store.keys()].sort()).toEqual([BUILD.cache, "someone-else"]);
    // A browser without navigation preload.
    await activate(BUILD, caches, {} as ServiceWorkerRegistration);
  });
});
