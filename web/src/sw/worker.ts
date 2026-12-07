/**
 * The service worker's logic (src/sw/sw.ts wires it to the worker's events; vite.config.ts
 * `serviceWorker()` builds it into dist/sw.js with this build's file list). It is what makes the
 * installed app answer without a connection, and it stores only the UI build's own files and the
 * offline page: nothing a visitor typed, created, opened or received.
 *
 * - install: this build's files (dist/assets, the favicon) and the offline page into the cache
 *   `hush-<build>`;
 * - activate: navigation preload on; the caches of other builds deleted;
 * - a page load goes to the network as without a worker (navigation preload: the request starts
 *   in parallel with the worker and is used exactly once, so nothing is requested twice). Only
 *   when it fails for want of a connection does the offline page answer instead;
 * - a request for one of this build's files is served from the cache;
 * - everything else (API calls, sign-in, uploads, other origins, other methods) is left to the
 *   browser: the worker neither answers nor stores it.
 */

export interface SwBuild {
  /** The cache for this build: CACHE_PREFIX + the build ID. */
  cache: string;
  /**
   * This build's files (URL paths): dist/assets (their names carry their content hash), and the
   * default favicon, which offline.html shows.
   */
  assets: string[];
  /** The offline page's URL path (Hush serves it; a separately hosted UI has none). */
  offline: string;
}

export const CACHE_PREFIX = "hush-";

type Fetch = (req: Request | string) => Promise<Response>;

/** Caches this build's files and, if the server has one, the offline page. */
export async function install(build: SwBuild, caches: CacheStorage, fetchFn: Fetch): Promise<void> {
  const cache = await caches.open(build.cache);
  await cache.addAll(build.assets);
  try {
    const res = await fetchFn(build.offline);
    if (res.ok && (res.headers.get("Content-Type") ?? "").startsWith("text/html")) await cache.put(build.offline, res);
  } catch {
    // No offline page: without a connection the browser shows its own error, as without a worker.
  }
}

/** Turns navigation preload on and deletes the caches of other builds. */
export async function activate(build: SwBuild, caches: CacheStorage, registration: Pick<ServiceWorkerRegistration, "navigationPreload">): Promise<void> {
  await registration.navigationPreload?.enable().catch(() => undefined);
  for (const key of await caches.keys()) {
    if (key.startsWith(CACHE_PREFIX) && key !== build.cache) await caches.delete(key);
  }
}

/** How the worker answers `req`: as a page load, as one of the build's files, or not at all (null). */
export function route(build: SwBuild, origin: string, req: Request): "page" | "asset" | null {
  if (req.method !== "GET") return null;
  const url = new URL(req.url);
  if (url.origin !== origin) return null;
  if (req.mode === "navigate") return "page";
  return build.assets.includes(url.pathname) ? "asset" : null;
}

/**
 * A page load: the preloaded response (or the network's), as the browser would have had it; the
 * offline page only when there is no response at all.
 */
export async function page(preload: Promise<Response | undefined> | undefined, req: Request, build: SwBuild, caches: CacheStorage, fetchFn: Fetch): Promise<Response> {
  try {
    return (await preload) ?? (await fetchFn(req));
  } catch (err) {
    const offline = await caches.match(build.offline, { cacheName: build.cache });
    if (offline) return offline;
    throw err;
  }
}

/** One of this build's files: from the cache, else from the network. */
export async function asset(req: Request, build: SwBuild, caches: CacheStorage, fetchFn: Fetch): Promise<Response> {
  // ignoreVary: the server varies by Accept-Encoding, which a worker's requests don't show.
  return (await caches.match(req, { cacheName: build.cache, ignoreVary: true })) ?? fetchFn(req);
}
