import type { Page } from "@playwright/test";

/**
 * Layout-shift recording. Installs a buffered PerformanceObserver before any page script runs
 * and keeps every layout-shift entry that wasn't caused by recent input (the same rule CLS
 * uses). The total is the sum of all such entries: stricter than CLS's worst session window.
 */
export interface ShiftEntry {
  value: number;
  url: string;
  sources: string[];
}

declare global {
  interface Window {
    __shifts?: ShiftEntry[];
  }
}

export async function recordLayoutShifts(page: Page) {
  await page.addInitScript(() => {
    window.__shifts = [];
    const describe = (n: Node | null | undefined) => {
      if (!n || !(n instanceof Element)) return String(n?.nodeName ?? "?");
      const cls = typeof n.className === "string" && n.className ? "." + n.className.trim().split(/\s+/).join(".") : "";
      return `${n.tagName.toLowerCase()}${n.id ? "#" + n.id : ""}${cls} "${(n.textContent ?? "").trim().slice(0, 40)}"`;
    };
    try {
      new PerformanceObserver((list) => {
        for (const e of list.getEntries() as unknown as {
          value: number;
          hadRecentInput: boolean;
          sources?: { node?: Node }[];
        }[]) {
          if (e.hadRecentInput) continue;
          window.__shifts!.push({
            value: e.value,
            url: location.pathname,
            sources: (e.sources ?? []).map((s) => describe(s.node)),
          });
        }
      }).observe({ type: "layout-shift", buffered: true });
    } catch {
      /* not supported */
    }
  });
}

/** Lets pending frames paint so their shifts are reported. */
async function settle(page: Page) {
  await page.evaluate(
    () => new Promise<void>((r) => requestAnimationFrame(() => requestAnimationFrame(() => setTimeout(r, 50)))),
  );
}

/** Shifts recorded in the current document since it loaded (or since the last reset). */
export async function layoutShifts(page: Page): Promise<{ total: number; entries: ShiftEntry[] }> {
  await settle(page);
  const entries = await page.evaluate(() => window.__shifts ?? []);
  return { total: entries.reduce((s, e) => s + e.value, 0), entries };
}

export async function resetLayoutShifts(page: Page) {
  await settle(page);
  await page.evaluate(() => {
    window.__shifts = [];
  });
}

export const CLS_BUDGET = 0.01;
