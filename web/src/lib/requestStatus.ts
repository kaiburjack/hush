/**
 * Live status of the requests stored in this browser, shared by the /request list and the nav
 * badge ("replies waiting"). One status lookup per request at a time; terminal states are cached.
 */
import { useEffect, useState } from "react";
import { ApiError, api, type RequestStatus } from "../api";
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

/** Fetches the status of one stored request (deduplicated). */
export function checkStatus(rec: StoredRequest, force = false): Promise<void> {
  if (!force && terminal(statuses.get(rec.id))) return Promise.resolve();
  const running = inflight.get(rec.id);
  if (running) return running;
  const p = api
    .requestResponse(rec.id, rec.manageToken)
    .then(
      (r) => {
        statuses.set(rec.id, r.status);
      },
      (e: unknown) => {
        if (e instanceof ApiError && (e.code === "not_found" || e.code === "forbidden" || e.code === "unauthorized")) {
          statuses.set(rec.id, "gone");
        }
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
  emit();
}

/** For tests. */
export function resetStatuses() {
  statuses.clear();
  inflight.clear();
}

function needsCheck(rec: StoredRequest): boolean {
  return !rec.cancelled && !rec.collected;
}

const POLL_MS = 60_000;

/** No reply yet, or one whose file is still uploading: worth checking again. */
export const waitingForReply = (s: LocalStatus | undefined) => s === "open" || s === "fulfilling";

/**
 * Stored requests plus their live statuses. Re-checks open requests every minute while the page is
 * visible, and immediately when the stored set changes.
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
    const check = () => {
      for (const r of recs) if (needsCheck(r)) void checkStatus(r);
    };
    check();
    const t = window.setInterval(() => {
      if (document.visibilityState === "visible") {
        for (const r of recs) if (needsCheck(r) && waitingForReply(statuses.get(r.id))) void checkStatus(r, true);
      }
    }, POLL_MS);
    return () => window.clearInterval(t);
  }, [recs, enabled]);

  return { recs, status: (id) => statuses.get(id) };
}

/** Number of stored requests whose reply is waiting to be collected (nav badge). */
export function useWaitingReplies(enabled: boolean): number {
  const { recs, status } = useLocalRequests(enabled);
  if (!enabled) return 0;
  return recs.filter((r) => phaseOf(r, status(r.id)) === "provided").length;
}
