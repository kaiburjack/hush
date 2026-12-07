// @vitest-environment jsdom
import { cleanup, render, screen, waitFor } from "@testing-library/react";
import { MemoryRouter } from "../lib/router";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type { Receipt } from "../api";
import { ConfigProvider } from "../config";
import {
  RECEIPT_PRUNE_AFTER_MS,
  RECEIPT_RETENTION_MS,
  listReceipts,
  pruneReceipts,
  receiptLapsed,
  type StoredReceipt,
} from "../lib/receiptStore";
import { fakeServer, testConfig, type FakeServer } from "../test/server";
import { ReceiptsPage } from "./ReceiptsPage";

const DAY = 86_400_000;
let srv: FakeServer;

const iso = (ms: number) => new Date(ms).toISOString();
/** Rows showing a status (the pill also holds every other label, hidden, to keep its size). */
const pills = (status: string) => document.querySelectorAll(`.pill-${status}`).length;

function store(n: number, expiresAt: number, prefix = "LIVE"): StoredReceipt[] {
  return Array.from({ length: n }, (_, i) => {
    const id = `sec_${prefix}${String(i).padStart(4, "0")}`;
    const rec: StoredReceipt = {
      v: 1,
      secretId: id,
      token: `token-${id}-0000000000`,
      createdAt: iso(expiresAt - DAY + i),
      expiresAt: iso(expiresAt),
      oneTime: true,
      hasFile: false,
    };
    localStorage.setItem(`hush:receipt:${id}`, JSON.stringify(rec));
    return rec;
  });
}

const receipt = (secretId: string): Receipt => ({
  id: "r",
  secretId,
  createdAt: iso(Date.now() - DAY),
  expiresAt: iso(Date.now() + DAY),
  oneTime: true,
  hasFile: false,
  status: "pending",
  views: 0,
  firstViewedAt: null,
  lastViewedAt: null,
});

function mount() {
  srv.on("GET /api/config", testConfig());
  return render(
    <ConfigProvider>
      <MemoryRouter initialEntries={["/receipts"]}>
        <ReceiptsPage />
      </MemoryRouter>
    </ConfigProvider>,
  );
}

beforeEach(() => {
  localStorage.clear();
  srv = fakeServer();
});
afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
  localStorage.clear();
});

describe("receipt store: lapsed and pruned entries", () => {
  it("an entry lapses once expiry + the server's retention has passed", () => {
    const now = Date.now();
    expect(receiptLapsed({ expiresAt: iso(now + DAY) }, now)).toBe(false);
    expect(receiptLapsed({ expiresAt: iso(now - RECEIPT_RETENTION_MS + 1000) }, now)).toBe(false);
    expect(receiptLapsed({ expiresAt: iso(now - RECEIPT_RETENTION_MS - 1000) }, now)).toBe(true);
  });

  it("prunes only entries that expired more than the prune age ago", () => {
    const now = Date.now();
    store(2, now + DAY, "LIVE");
    store(1, now - RECEIPT_RETENTION_MS - DAY, "LAPS");
    store(3, now - RECEIPT_PRUNE_AFTER_MS - DAY, "OLDD");
    const changed = vi.fn();
    window.addEventListener("hush:receipts-changed", changed);
    expect(pruneReceipts(now)).toBe(3);
    window.removeEventListener("hush:receipts-changed", changed);
    expect(changed).toHaveBeenCalledTimes(1);
    expect(listReceipts().map((r) => r.secretId).sort()).toEqual(["sec_LAPS0000", "sec_LIVE0000", "sec_LIVE0001"]);
    expect(pruneReceipts(now)).toBe(0);
  });
});

describe("ReceiptsPage status lookups", () => {
  it("asks about at most 4 receipts at a time, and every live one gets its status", async () => {
    store(13, Date.now() + DAY);
    let inFlight = 0;
    let peak = 0;
    srv.on("GET /api/receipts", async ({ headers }) => {
      inFlight++;
      peak = Math.max(peak, inFlight);
      await new Promise((r) => setTimeout(r, 5));
      inFlight--;
      const token = headers.get("X-Receipt-Token")!;
      return Response.json(receipt(token.slice("token-".length, "token-".length + 12)));
    });
    mount();
    await waitFor(() => expect(pills("pending")).toBe(13));
    expect(srv.count("GET /api/receipts")).toBe(13);
    expect(peak).toBeLessThanOrEqual(4);
    expect(peak).toBeGreaterThan(1);
  });

  it("doesn't ask about lapsed receipts (shown as removed) and drops very old ones from storage", async () => {
    const now = Date.now();
    store(2, now + DAY, "LIVE");
    store(3, now - RECEIPT_RETENTION_MS - DAY, "LAPS");
    store(2, now - RECEIPT_PRUNE_AFTER_MS - DAY, "OLDD");
    srv.on("GET /api/receipts", ({ headers }) => Response.json(receipt(headers.get("X-Receipt-Token")!.slice(6, 18))));
    mount();
    expect(await screen.findAllByRole("listitem")).toHaveLength(5);
    await waitFor(() => expect(pills("pending")).toBe(2));
    expect(pills("gone")).toBe(3);
    expect(srv.count("GET /api/receipts")).toBe(2);
    expect(srv.calls.every((c) => !c.headers.get("X-Receipt-Token")?.includes("LAPS"))).toBe(true);
    expect(listReceipts().some((r) => r.secretId.startsWith("sec_OLDD"))).toBe(false);
    // Lapsed entries count as finished, so they can be cleared.
    expect((screen.getByRole("button", { name: "Clear finished" }) as HTMLButtonElement).disabled).toBe(false);
  });
});
