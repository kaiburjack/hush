/**
 * A static host for the built UI (web/dist), as README "Hosting the UI separately" describes:
 * the documented security headers (CSP naming the API), SPA fallback, and a runtime
 * /config.json naming the API. One listener per argument:
 *
 *   node e2e/static-ui.mjs 18412=http://localhost:18411 18413=- 18419=assets:http://localhost:18418
 *
 * "-" serves no config.json (404: same-origin mode). "assets:<origin>" is an asset origin
 * (http.assets_url = http://127.0.0.1:<port>/hush, examples/asset-origin) instead: only
 * /hush/assets/<file>, with Access-Control-Allow-Origin for that Hush origin. Binds 127.0.0.1
 * only; browse it as http://localhost:<port> or http://127.0.0.1:<port> (different sites to the
 * browser).
 */
import { createReadStream, statSync } from "node:fs";
import { createServer } from "node:http";
import { extname, join, normalize, resolve, sep } from "node:path";

const dist = resolve(import.meta.dirname, "../dist");

const TYPES = {
  ".html": "text/html; charset=utf-8",
  ".js": "text/javascript; charset=utf-8",
  ".css": "text/css; charset=utf-8",
  ".svg": "image/svg+xml",
  ".png": "image/png",
  ".ico": "image/x-icon",
  ".json": "application/json",
  ".woff2": "font/woff2",
  ".txt": "text/plain; charset=utf-8",
};

const PERMISSIONS =
  "accelerometer=(), autoplay=(), bluetooth=(), browsing-topics=(), camera=(), clipboard-write=(self), display-capture=(), " +
  "encrypted-media=(), fullscreen=(), gamepad=(), geolocation=(), gyroscope=(), hid=(), idle-detection=(), local-fonts=(), " +
  "magnetometer=(), microphone=(), midi=(), payment=(), picture-in-picture=(), publickey-credentials-get=(), " +
  "screen-wake-lock=(), serial=(), speaker-selection=(), usb=(), web-share=(), xr-spatial-tracking=()";

/** The headers README recommends for the static host, for an API at `api` (an origin, or ""). */
export function securityHeaders(api) {
  const a = api ? ` ${api}` : "";
  return {
    "Content-Security-Policy":
      `default-src 'self'; script-src 'self'; style-src 'self'${a}; img-src 'self' data: blob:${a}; ` +
      `connect-src 'self'${a}; font-src 'self'${a}; object-src 'none'; base-uri 'none'; form-action 'self'; ` +
      `frame-ancestors 'none'; require-trusted-types-for 'script'; trusted-types 'none'`,
    "Referrer-Policy": "no-referrer",
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Cross-Origin-Opener-Policy": "same-origin",
    "Cross-Origin-Embedder-Policy": "require-corp",
    "Cross-Origin-Resource-Policy": "same-origin",
    "Origin-Agent-Cluster": "?1",
    "Permissions-Policy": PERMISSIONS,
  };
}

/**
 * The SPA pages whose path never carries a secret, request or inbox ID (the server's
 * idFreePages). Every other path is treated as carrying one (default deny), so a shared cache
 * or CDN never stores a response keyed by an ID.
 */
const ID_FREE = new Set(["/", "/index.html", "/receipt", "/request", "/dashboard", "/receipts", "/help"]);
const PRIVATE = { "Cache-Control": "private, no-cache", "CDN-Cache-Control": "no-store", "Surrogate-Control": "no-store" };

/** Caching per README: hashed assets immutable, ID-free pages no-cache, everything else private. */
export function cacheHeaders(path, found) {
  if (path === "/config.json") return { "Cache-Control": "no-store" };
  if (path.startsWith("/assets/")) return found ? { "Cache-Control": "public, max-age=31536000, immutable" } : { "Cache-Control": "no-store" };
  if (ID_FREE.has(path) || ID_FREE.has(path.replace(/\/$/, ""))) return { "Cache-Control": "no-cache" };
  return PRIVATE;
}

function fileAt(urlPath) {
  let p;
  try {
    p = decodeURIComponent(urlPath);
  } catch {
    return null;
  }
  const full = normalize(join(dist, p));
  if (full !== dist && !full.startsWith(dist + sep)) return null;
  try {
    return statSync(full).isFile() ? full : null;
  } catch {
    return null;
  }
}

/** An asset origin: flat file names below /hush/assets/, CORS for `allowed` only (examples/asset-origin). */
function assetOrigin(allowed) {
  return (req, res) => {
    const path = new URL(req.url ?? "/", "http://x").pathname;
    const name = /^\/hush\/assets\/([A-Za-z0-9_-][A-Za-z0-9_.-]*)$/.exec(path)?.[1];
    const file = name && (req.method === "GET" || req.method === "HEAD") ? fileAt(`/assets/${name}`) : null;
    res.setHeader("X-Content-Type-Options", "nosniff");
    if (!file) {
      res.writeHead(404, { "Cache-Control": "no-store", "Content-Type": "text/plain" }).end("not found");
      return;
    }
    const cors = req.headers.origin === allowed ? { "Access-Control-Allow-Origin": allowed } : {};
    res.writeHead(200, {
      ...cors,
      Vary: "Origin",
      "Cache-Control": "public, max-age=31536000, immutable",
      "Content-Type": TYPES[extname(file)] ?? "application/octet-stream",
    });
    if (req.method === "HEAD") res.end();
    else createReadStream(file).pipe(res);
  };
}

function listen(port, apiUrl) {
  if (apiUrl.startsWith("assets:")) {
    const server = createServer(assetOrigin(apiUrl.slice("assets:".length)));
    return new Promise((ok, fail) => {
      server.once("error", fail);
      server.listen(port, "127.0.0.1", () => ok(server));
    });
  }
  const api = apiUrl === "-" ? "" : apiUrl;
  const origin = api ? new URL(api).origin : "";
  const headers = securityHeaders(origin);
  const server = createServer((req, res) => {
    for (const [k, v] of Object.entries(headers)) res.setHeader(k, v);
    if (req.method !== "GET" && req.method !== "HEAD") {
      res.writeHead(405, { Allow: "GET, HEAD" }).end();
      return;
    }
    const path = new URL(req.url ?? "/", "http://x").pathname;
    if (path === "/config.json") {
      res.writeHead(api ? 200 : 404, { ...cacheHeaders(path), "Content-Type": api ? "application/json" : "text/plain" });
      res.end(req.method === "HEAD" ? undefined : api ? JSON.stringify({ apiUrl: api }) : "not found");
      return;
    }
    let file = path === "/" ? null : fileAt(path);
    if (!file && (path.startsWith("/assets/") || (extname(path) !== "" && path !== "/index.html"))) {
      res.writeHead(404, { ...cacheHeaders(path, false), "Content-Type": "text/plain" }).end("not found");
      return;
    }
    file ??= join(dist, "index.html"); // SPA fallback
    res.writeHead(200, { ...cacheHeaders(path, true), "Content-Type": TYPES[extname(file)] ?? "application/octet-stream" });
    if (req.method === "HEAD") res.end();
    else createReadStream(file).pipe(res);
  });
  return new Promise((ok, fail) => {
    server.once("error", fail);
    server.listen(port, "127.0.0.1", () => ok(server));
  });
}

const specs = process.argv.slice(2);
if (specs.length === 0) {
  console.error("usage: node e2e/static-ui.mjs <port>=<apiUrl|-|assets:origin>...");
  process.exit(2);
}
// In order: the last port answering means every listener is up (Playwright waits for it).
for (const spec of specs) {
  const i = spec.indexOf("=");
  await listen(Number(spec.slice(0, i)), spec.slice(i + 1));
}
