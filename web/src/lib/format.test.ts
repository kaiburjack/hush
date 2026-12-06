import { describe, expect, it } from "vitest";
import { formatBytes, formatDateTime, formatDuration, formatRelative } from "./format";

describe("formatDuration", () => {
  it.each([
    [60, "1 minute"],
    [90 * 60, "90 minutes"],
    [3600, "1 hour"],
    [2 * 3600, "2 hours"],
    [86400, "1 day"],
    [3 * 86400, "3 days"],
    [7 * 86400, "1 week"],
    [14 * 86400, "2 weeks"],
    [10 * 86400, "10 days"],
    [36 * 3600, "36 hours"],
    [30 * 86400, "30 days"],
    [90 * 86400, "90 days"],
  ])("%i s → %s", (s, want) => {
    expect(formatDuration(s)).toBe(want);
  });

  it("rounds odd durations sensibly and never shows 0", () => {
    expect(formatDuration(3601)).toBe("1 hour");
    expect(formatDuration(5400 + 1)).toBe("2 hours");
    expect(formatDuration(30)).toBe("1 minute");
    expect(formatDuration(1)).toBe("1 minute");
    expect(formatDuration(150)).toBe("3 minutes");
  });
});

describe("formatBytes", () => {
  it.each([
    [0, "0 B"],
    [1, "1 B"],
    [1023, "1023 B"],
    [1024, "1.0 KB"],
    [1536, "1.5 KB"],
    [100 * 1024, "100 KB"],
    [1024 * 1024 - 1, "1.0 MB"],
    [2 ** 30 - 1, "1.0 GB"],
    [1023.96 * 1024, "1.0 MB"],
    [1023.4 * 1024, "1023 KB"],
    [1024 * 1024, "1.0 MB"],
    [3.5 * 1024 * 1024, "3.5 MB"],
    [100 * 1024 * 1024, "100 MB"],
    [1024 ** 3, "1.0 GB"],
    [1024 ** 4, "1.0 TB"],
    [5 * 1024 ** 5, "5120 TB"],
  ])("%i → %s", (n, want) => {
    expect(formatBytes(n)).toBe(want);
  });
});

// The UI language is English in unit tests (src/test/setup.ts); German has its own tests.
describe("formatRelative (en)", () => {
  const now = Date.parse("2026-01-01T12:00:00Z");
  const at = (s: number) => new Date(now + s * 1000).toISOString();
  it.each([
    [0, "now"],
    [30, "in 30 seconds"],
    [-30, "30 seconds ago"],
    [90, "in 2 minutes"],
    [3600, "in 1 hour"],
    [-2 * 3600, "2 hours ago"],
    [86400, "tomorrow"],
    [-86400, "yesterday"],
    [3 * 86400, "in 3 days"],
    [7 * 86400, "next week"],
    [21 * 86400, "in 3 weeks"],
  ])("%i s → %s", (s, want) => {
    expect(formatRelative(at(s), now)).toBe(want);
  });
});

describe("formatDateTime", () => {
  it("formats a date with the year and a time", () => {
    const s = formatDateTime("2026-03-04T05:06:00Z");
    expect(s).toMatch(/2026/);
    expect(s).toMatch(/\d{1,2}:\d{2}/);
  });
});

describe("formatters never throw on bad dates (imported data)", () => {
  it.each(["next week", "", "2026-13-45T99:00:00Z"])("%s", (s) => {
    expect(() => formatDateTime(s)).not.toThrow();
    expect(() => formatRelative(s)).not.toThrow();
    expect(formatDateTime(s)).toBe("");
  });
  it("negative and NaN byte counts", () => {
    expect(formatBytes(-5)).toBe("0 B");
    expect(formatBytes(Number.NaN)).toBe("0 B");
  });
});
