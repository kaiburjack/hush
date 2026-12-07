/**
 * Live status of the requests stored in this browser, shared by the /request list and the nav
 * badge ("replies waiting"). One status lookup per request at a time, at most
 * STATUS_CHECK_CONCURRENCY at once (a long list must not trip the server's rate limit); terminal
 * states are cached, also across page loads (localStorage), and never looked up again. Only the
 * server's own answers count as terminal: a 404/403/401 without one of its error codes (a proxy,
 * an ingress default backend during a rollout) says nothing about the request. A failed lookup is
 * tried again, backing off.
 */
import { useEffect, useState } from "react";
import { ApiError, api, type RequestStatus } from "../api";
import { STATUS_CHECK_CONCURRENCY, forEachLimited } from "./pool";
import { REQUESTS_CHANGED, listRequests, type StoredRequest } from "./requestStore";

export type LocalStatus = RequestStatus | "gone";

/** What the requester sees (Yopass: Awaiting secret / Secret provided / Collected / Expired / Revoked). */
export type RequestPhase = "awaiting" | "uploading" | "provided" | "collected" | "expired" | "revoked" | "gone";

export function phaseOf(rec: StoredRequest, status: LocalStatus | undefined): RequestPhase | null {
  if (rec.cancelled) return "revoked";
  if (rec.collected) return "collected";
  switch (status) {
    case undefined:
      return null;
    case "open":
      return "awaiting";
    case "fulfilling":
      return "uploading";
    case "fulfilled":
      return "provided";
    case "cancelled":
      return "revoked";
    case "expired":
      return "expired";
    case "gone":
      return "gone";
  }
}

const statuses = new Map<string, LocalStatus>();
const inflight = new Map<string, Promise<void>>();
const EVENT = "hush:request-status";

function emit() {
  window.dispatchEvent(new Event(EVENT));
}

const terminal = (s: LocalStatus | undefined) => s === "cancelled" || s === "expired" || s === "gone";

/**
 * Terminal statuses of stored requests, kept across page loads: `{ [id]: status }`. Versioned:
 * the unversioned key could hold a "gone" learnt from a proxy's stray 404, so it is dropped.
 */
export const TERMINAL_KEY = "hush:request-terminal:v2";
const LEGACY_TERMINAL_KEY = "hush:request-terminal";
let terminalLoaded = false;

/** The remembered terminal statuses by request ID: a Map, so no ID is ever a property name. */
function readTerminal(): Map<string, LocalStatus> {
  try {
    const v = JSON.parse(localStorage.getItem(TERMINAL_KEY) ?? "{}") as unknown;
    return v && typeof v === "object" && !Array.isArray(v) ? new Map(Object.entries(v as Record<string, LocalStatus>)) : new Map();
  } catch {
    return new Map();
  }
}

/** Seeds the in-memory statuses with the remembered terminal ones (once per page load). */
function loadTerminal(): void {
  if (terminalLoaded) return;
  terminalLoaded = true;
  try {
    localStorage.removeItem(LEGACY_TERMINAL_KEY);
  } catch {
    /* storage disabled */
  }
  for (const [id, s] of readTerminal()) if (terminal(s) && !statuses.has(id)) statuses.set(id, s);
}

/**
 * Remembers a terminal status, or forgets a remembered one when the request turns out not to be
 * terminal after all; entries of requests no longer stored here are dropped.
 */
function rememberTerminal(id: string, s: LocalStatus): void {
  try {
    const known = readTerminal();
    if (!terminal(s) && !known.has(id)) return;
    const stored = new Set(listRequests().map((r) => r.id));
    known.set(id, s);
    // Object.fromEntries defines own properties ("__proto__" included): nothing reaches a prototype.
    const kept = Object.fromEntries([...known].filter(([k, v]) => stored.has(k) && terminal(v)));
    localStorage.setItem(TERMINAL_KEY, JSON.stringify(kept));
  } catch {
    /* storage full or disabled: the status is looked up again next time */
  }
}

/** Failed lookups per request: the next try waits RETRY_BASE_MS · 2^(n-1), at most RETRY_MAX_MS. */
const failures = new Map<string, { n: number; next: number }>();
export const RETRY_BASE_MS = 60_000;
export const RETRY_MAX_MS = 30 * 60_000;

/** A request whose status couldn't be read: is another try due? */
function retryDue(id: string, now = Date.now()): boolean {
  const f = failures.get(id);
  return !f || now >= f.next;
}

/** The server's own "this request is gone for you" (never a proxy's bare 404/403/401). */
export function isGoneAnswer(e: unknown): boolean {
  return e instanceof ApiError && !e.uncoded && (e.code === "not_found" || e.code === "forbidden" || e.code === "unauthorized");
}

/** Fetches the status of one stored request (deduplicated). */
export function checkStatus(rec: StoredRequest, force = false): Promise<void> {
  loadTerminal();
  if (!force && terminal(statuses.get(rec.id))) return Promise.resolve();
  const running = inflight.get(rec.id);
  if (running) return running;
  const p = api
    .requestResponse(rec.id, rec.manageToken)
    .then(
      (r) => {
        failures.delete(rec.id);
        statuses.set(rec.id, r.status);
        rememberTerminal(rec.id, r.status);
      },
      (e: unknown) => {
        if (isGoneAnswer(e)) {
          failures.delete(rec.id);
          statuses.set(rec.id, "gone");
          rememberTerminal(rec.id, "gone");
          return;
        }
        // Unknown for now: keep what was known, and try again later (backing off).
        const n = (failures.get(rec.id)?.n ?? 0) + 1;
        failures.set(rec.id, { n, next: Date.now() + Math.min(RETRY_MAX_MS, RETRY_BASE_MS * 2 ** (n - 1)) });
      },
    )
    .finally(() => {
      inflight.delete(rec.id);
      emit();
    });
  inflight.set(rec.id, p);
  return p;
}

export function setStatus(id: string, status: LocalStatus) {
  statuses.set(id, status);
  rememberTerminal(id, status);
  emit();
}

/** For tests: forget what this page load knows (the remembered terminal statuses are read again). */
export function resetStatuses() {
  statuses.clear();
  inflight.clear();
  failures.clear();
  terminalLoaded = false;
}

function needsCheck(rec: StoredRequest): boolean {
  return !rec.cancelled && !rec.collected;
}

const POLL_MS = 60_000;

/** No reply yet, or one whose file is still uploading: worth checking again. */
export const waitingForReply = (s: LocalStatus | undefined) => s === "open" || s === "fulfilling";

/**
 * Stored requests plus their live statuses. Re-checks open requests every minute while the page is
 * visible (and requests whose status couldn't be read, backing off), and immediately when the
 * stored set changes.
 */
export function useLocalRequests(enabled = true): { recs: StoredRequest[]; status: (id: string) => LocalStatus | undefined } {
  const [recs, setRecs] = useState<StoredRequest[]>(listRequests);
  const [, setTick] = useState(0);

  useEffect(() => {
    const refreshList = () => setRecs(listRequests());
    const bump = () => setTick((t) => t + 1);
    window.addEventListener(REQUESTS_CHANGED, refreshList);
    window.addEventListener("storage", refreshList);
    window.addEventListener(EVENT, bump);
    return () => {
      window.removeEventListener(REQUESTS_CHANGED, refreshList);
      window.removeEventListener("storage", refreshList);
      window.removeEventListener(EVENT, bump);
    };
  }, []);

  useEffect(() => {
    if (!enabled) return;
    loadTerminal();
    let stopped = false;
    const stop = () => stopped;
    void forEachLimited(
      recs.filter((r) => needsCheck(r) && !terminal(statuses.get(r.id))),
      STATUS_CHECK_CONCURRENCY,
      (r) => checkStatus(r),
      stop,
    );
    const t = window.setInterval(() => {
      if (document.visibilityState === "visible") {
        // Waiting for a reply, or not known at all (the last lookup failed; backing off).
        const due = recs.filter((r) => {
          if (!needsCheck(r)) return false;
          const s = statuses.get(r.id);
          return waitingForReply(s) || (s === undefined && retryDue(r.id));
        });
        void forEachLimited(due, STATUS_CHECK_CONCURRENCY, (r) => checkStatus(r, true), stop);
      }
    }, POLL_MS);
    return () => {
      stopped = true;
      window.clearInterval(t);
    };
  }, [recs, enabled]);

  loadTerminal();
  return { recs, status: (id) => statuses.get(id) };
}

/** Number of stored requests whose reply is waiting to be collected (nav badge). */
export function useWaitingReplies(enabled: boolean): number {
  const { recs, status } = useLocalRequests(enabled);
  if (!enabled) return 0;
  return recs.filter((r) => phaseOf(r, status(r.id)) === "provided").length;
}
