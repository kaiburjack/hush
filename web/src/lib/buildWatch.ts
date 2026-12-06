/**
 * Version skew: notices when the server now serves a different UI bundle than the one this tab
 * runs, and reloads at a safe moment (README "Zero-downtime updates and asset hosting").
 *
 * - Baseline: `<meta name="hush-build">` (rendered by Hush, or written by the Vite build for a
 *   separately hosted UI). Without it the comparison is off.
 * - Every API response carries `X-Hush-Build`; IDs are opaque and compared for equality only,
 *   which also covers rollbacks.
 * - An update counts only once the same different ID was seen MIN_SIGHTINGS times over at least
 *   MIN_SPAN_MS with no sighting of our own ID in between (a rolling update answers from old and
 *   new instances alternately); any sighting of our own ID starts over.
 * - Never reload while something would be lost: a revealed secret or reply, a one-time secret
 *   held in memory (lib/heldSecrets), a running transfer or encryption, a form with unsaved input
 *   (holds, see `useHoldReload`).
 * - Loop protection: sessionStorage remembers the build we last reloaded for; if the reloaded page
 *   still runs another bundle (a cached shell), we only offer the reload.
 */
import { useEffect, useSyncExternalStore } from "react";

export const BUILD_HEADER = "X-Hush-Build";
export const RELOADED_FOR_KEY = "hush:reloaded-for";
export const MIN_SIGHTINGS = 3;
export const MIN_SPAN_MS = 60_000;

/**
 * SPA routes whose URL carries no secret, request or inbox ID: the server's idFreePages
 * (internal/server/server.go). Only these are loaded in full instead of routed in place.
 */
const ID_FREE = new Set(["/", "/index.html", "/receipt", "/request", "/dashboard", "/receipts", "/help"]);

export function isIdFreePath(pathname: string): boolean {
  return ID_FREE.has(pathname.length > 1 ? pathname.replace(/\/+$/, "") : pathname);
}

type KV = Pick<Storage, "getItem" | "setItem">;

export interface BuildSnapshot {
  /** The newer build the server settled on; null while none is confirmed. */
  update: string | null;
  /** Something on the page must not be lost to a reload. */
  held: boolean;
  /** The user dismissed the notice for this update. */
  dismissed: boolean;
}

export class BuildWatcher {
  private candidate: { id: string; first: number; count: number } | null = null;
  private update: string | null = null;
  private dismissedFor: string | null = null;
  private holds = 0;
  private listeners = new Set<() => void>();
  private snap: BuildSnapshot = { update: null, held: false, dismissed: false };

  constructor(
    /** The build this page runs (null: unknown, nothing is compared). */
    readonly own: string | null,
    private readonly now: () => number = Date.now,
    private readonly storage: () => KV | null = defaultStorage,
  ) {}

  /** Records one response's X-Hush-Build value (null or empty: ignored). */
  observe(id: string | null | undefined): void {
    const v = id?.trim();
    if (!this.own || !v) return;
    if (v === this.own) {
      // Our own bundle is (again) being served: nothing to do, and any count starts over.
      this.candidate = null;
      this.setUpdate(null);
      return;
    }
    const t = this.now();
    if (this.candidate?.id !== v) this.candidate = { id: v, first: t, count: 0 };
    this.candidate.count++;
    if (this.candidate.count >= MIN_SIGHTINGS && t - this.candidate.first >= MIN_SPAN_MS) this.setUpdate(v);
  }

  /** Keeps the page from reloading itself until the returned function is called. */
  hold(): () => void {
    this.holds++;
    this.emit();
    let released = false;
    return () => {
      if (released) return;
      released = true;
      this.holds--;
      this.emit();
    };
  }

  dismiss(): void {
    this.dismissedFor = this.update;
    this.emit();
  }

  /** May the page reload on its own now (on the next navigation to an ID-free page)? */
  canReloadSilently(): boolean {
    return this.update !== null && this.holds === 0 && !this.reloadedFor(this.update);
  }

  /** Call right before a reload: the reloaded page won't reload by itself for the same build again. */
  markReload(): void {
    const target = this.update ?? this.candidate?.id;
    if (!target) return;
    try {
      this.storage()?.setItem(RELOADED_FOR_KEY, target);
    } catch {
      /* storage disabled: no loop protection, but the 60 s rule still limits it */
    }
  }

  snapshot = (): BuildSnapshot => this.snap;

  subscribe = (fn: () => void): (() => void) => {
    this.listeners.add(fn);
    return () => this.listeners.delete(fn);
  };

  private reloadedFor(id: string): boolean {
    try {
      return this.storage()?.getItem(RELOADED_FOR_KEY) === id;
    } catch {
      return false;
    }
  }

  private setUpdate(v: string | null) {
    if (this.update === v) return;
    this.update = v;
    this.emit();
  }

  private emit() {
    const next = { update: this.update, held: this.holds > 0, dismissed: this.update !== null && this.dismissedFor === this.update };
    const s = this.snap;
    if (s.update === next.update && s.held === next.held && s.dismissed === next.dismissed) return;
    this.snap = next;
    for (const fn of this.listeners) fn();
  }
}

function defaultStorage(): KV | null {
  try {
    return typeof sessionStorage === "undefined" ? null : sessionStorage;
  } catch {
    return null;
  }
}

/** The build this page runs: `<meta name="hush-build">`. */
export function pageBuild(): string | null {
  if (typeof document === "undefined") return null;
  const v = document.querySelector<HTMLMetaElement>('meta[name="hush-build"]')?.content.trim();
  return v || null;
}

/** Full page loads (an object, so tests can replace them: jsdom has no navigation). */
export const pageNav = {
  assign: (url: string) => window.location.assign(url),
  reload: () => window.location.reload(),
};

let current: BuildWatcher | null = null;

/** The page's watcher (created on first use, from the page's meta tag). */
export function buildWatcher(): BuildWatcher {
  current ??= new BuildWatcher(pageBuild());
  return current;
}

/** Tests: start over with another baseline (default: read the meta tag again). */
export function resetBuildWatcher(w?: BuildWatcher): void {
  current = w ?? null;
}

/** Feeds one response's X-Hush-Build header to the watcher. */
export function observeBuild(id: string | null | undefined): void {
  if (id) buildWatcher().observe(id);
}

/** Holds off any reload while `active` (a revealed secret, a transfer, unsaved input…). */
export function useHoldReload(active: boolean): void {
  useEffect(() => (active ? buildWatcher().hold() : undefined), [active]);
}

export function useBuildState(): BuildSnapshot {
  const w = buildWatcher();
  return useSyncExternalStore(w.subscribe, w.snapshot, w.snapshot);
}
