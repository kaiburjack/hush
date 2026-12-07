/**
 * Registers the service worker (src/sw/sw.ts, served as /sw.js) once the page has loaded, so it
 * never competes with the first view.
 *
 * The page's CSP requires Trusted Types for script URLs and allows one policy, "hush-sw", which
 * turns exactly "/sw.js" into one and refuses anything else. Only pages Hush serves register the
 * worker (they carry the config; main.tsx): their CSP is Hush's. A separately hosted UI's CSP is
 * its host's, which allows no policy (README "Hosting the UI separately"), so it doesn't try.
 * Without service workers (an old browser, a plain-HTTP origin) the app works as before.
 */

export const SW_URL = "/sw.js";
export const SW_POLICY = "hush-sw";

interface TrustedTypesFactory {
  createPolicy(name: string, rules: { createScriptURL(url: string): string }): { createScriptURL(url: string): unknown };
}

/** The worker's script URL, as a TrustedScriptURL where the browser has Trusted Types. */
export function swScriptURL(tt: TrustedTypesFactory | undefined): unknown {
  if (!tt) return SW_URL;
  const policy = tt.createPolicy(SW_POLICY, {
    createScriptURL(url) {
      if (url !== SW_URL) throw new TypeError(`${SW_POLICY}: refused ${url}`);
      return url;
    },
  });
  return policy.createScriptURL(SW_URL);
}

/** Registers the worker after the page's load event (once per page). */
export function registerServiceWorker(): void {
  if (!("serviceWorker" in navigator) || !window.isSecureContext) return;
  const go = () => {
    try {
      const url = swScriptURL((window as { trustedTypes?: TrustedTypesFactory }).trustedTypes);
      navigator.serviceWorker.register(url as string, { scope: "/", updateViaCache: "none" }).catch(() => undefined);
    } catch {
      // No policy allowed: no worker, and nothing else changes.
    }
  };
  if (document.readyState === "complete") setTimeout(go, 0);
  else addEventListener("load", () => setTimeout(go, 0), { once: true });
}
