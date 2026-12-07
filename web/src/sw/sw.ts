/**
 * The service worker's entry (served as /sw.js): wires src/sw/worker.ts to the worker's events.
 * vite.config.ts `serviceWorker()` builds it into one classic script with `__HUSH_SW__` (the
 * build's cache name, files and offline page) filled in, so every UI build has a different
 * worker, which the browser installs on its next page load.
 */
import { activate, asset, install, page, route, type SwBuild } from "./worker";

declare const __HUSH_SW__: SwBuild;

// The few service worker types used here (the app's TypeScript program has the DOM's, not the
// WebWorker library's).
interface ExtendableEvent extends Event {
  waitUntil(p: Promise<unknown>): void;
}
interface FetchEvent extends ExtendableEvent {
  readonly request: Request;
  readonly preloadResponse?: Promise<Response | undefined>;
  respondWith(r: Promise<Response>): void;
}
interface WorkerScope {
  readonly location: { readonly origin: string };
  readonly registration: ServiceWorkerRegistration;
  readonly clients: { claim(): Promise<void> };
  skipWaiting(): Promise<void>;
  addEventListener(type: "install" | "activate", listener: (e: ExtendableEvent) => void): void;
  addEventListener(type: "fetch", listener: (e: FetchEvent) => void): void;
}

const sw = self as unknown as WorkerScope;
const build = __HUSH_SW__;
const net = (req: Request | string) => fetch(req);

// A new build's worker takes over at once: pages load from the network anyway, and each page's
// files are named by their content, so an open page never gets another build's file for its own.
sw.addEventListener("install", (e) => e.waitUntil(install(build, caches, net).then(() => sw.skipWaiting())));
sw.addEventListener("activate", (e) => e.waitUntil(activate(build, caches, sw.registration).then(() => sw.clients.claim())));
sw.addEventListener("fetch", (e) => {
  const how = route(build, sw.location.origin, e.request);
  if (how === "page") e.respondWith(page(e.preloadResponse, e.request, build, caches, net));
  else if (how === "asset") e.respondWith(asset(e.request, build, caches, net));
});
