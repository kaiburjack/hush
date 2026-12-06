/**
 * Where the API lives (README "Hosting the UI separately", DESIGN §2.11).
 *
 * By default the UI is served by Hush itself and calls its own origin. A UI on a static host
 * learns the API's origin at startup from a runtime `/config.json` next to index.html
 * (`{"apiUrl": "https://api.example.com"}`), so one build works on any host. Every API and auth
 * call is then made against that origin, with credentials (the session cookie lives there).
 */
import { UNSAFE_URL_CHARS, pageOrigin } from "./validate";

/** "" = same origin as the page; else the API's origin (scheme://host[:port], no trailing slash). */
let base = "";

/** The runtime config file, next to index.html (Vite's base, "/" by default). */
export const RUNTIME_CONFIG_URL = `${import.meta.env.BASE_URL}config.json`;

/** localhost, 127.0.0.0/8 and [::1]: the only hosts plain http is accepted for (as by the server). */
export function isLoopbackHost(hostname: string): boolean {
  const h = hostname.toLowerCase();
  if (h === "localhost" || h === "[::1]") return true;
  return /^127(\.(25[0-5]|2[0-4]\d|1?\d?\d)){3}$/.test(h);
}

/**
 * Validates a runtime `apiUrl` and returns its origin, or null when it is not acceptable:
 * an absolute https URL (http only for loopback hosts), without user info, path, query or
 * fragment. Like Hush's public_url, the API is always served at the root of its origin.
 */
export function parseApiUrl(raw: unknown): string | null {
  if (typeof raw !== "string" || raw === "" || raw !== raw.trim() || UNSAFE_URL_CHARS.test(raw)) return null;
  if (!/^https?:\/\//i.test(raw)) return null;
  let u: URL;
  try {
    u = new URL(raw);
  } catch {
    return null;
  }
  if (u.protocol !== "https:" && !(u.protocol === "http:" && isLoopbackHost(u.hostname))) return null;
  if (u.username || u.password || u.search || u.hash || raw.includes("?") || raw.includes("#")) return null;
  if (u.pathname !== "/") return null;
  return u.origin;
}

/** Sets the API origin (null or the page's own origin: same-origin mode). */
export function setApiBase(origin: string | null, page = pageOrigin()) {
  base = origin && origin !== page ? origin : "";
}

/** The API's origin when it differs from the page's; "" in same-origin mode. */
export function apiBase(): string {
  return base;
}

/** The API's origin (the page's own in same-origin mode). */
export function apiOrigin(): string {
  return base || pageOrigin();
}

/** An API path ("/api/…", "/auth/…") as the URL to request. */
export function apiUrl(path: string): string {
  return base + path;
}

/**
 * Credentials mode for a request to `url`: "include" only for the API's origin when it is not
 * the page's (the session cookie must ride along); "same-origin" otherwise, as before.
 */
export function credentialsFor(url: string): RequestCredentials {
  if (!base) return "same-origin";
  try {
    return new URL(url, pageOrigin()).origin === base ? "include" : "same-origin";
  } catch {
    return "same-origin";
  }
}
