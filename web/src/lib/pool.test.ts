import { describe, expect, it } from "vitest";
import { forEachLimited } from "./pool";

const tick = () => new Promise((r) => setTimeout(r, 0));

describe("forEachLimited", () => {
  it("never runs more than `limit` at once, and runs every item once, in order", async () => {
    let inFlight = 0;
    let peak = 0;
    const started: number[] = [];
    await forEachLimited(
      Array.from({ length: 23 }, (_, i) => i),
      4,
      async (i) => {
        started.push(i);
        inFlight++;
        peak = Math.max(peak, inFlight);
        for (let k = 0; k < (i % 3) + 1; k++) await tick();
        inFlight--;
      },
    );
    expect(peak).toBe(4);
    expect(started).toEqual(Array.from({ length: 23 }, (_, i) => i));
  });

  it("handles fewer items than the limit, and none", async () => {
    const seen: string[] = [];
    await forEachLimited(["a", "b"], 4, async (s) => void seen.push(s));
    expect(seen).toEqual(["a", "b"]);
    await forEachLimited([], 4, async () => {
      throw new Error("not called");
    });
  });

  it("starts nothing new once stop() is true", async () => {
    let stopped = false;
    const seen: number[] = [];
    await forEachLimited(
      [1, 2, 3, 4, 5, 6],
      2,
      async (i) => {
        seen.push(i);
        if (i === 2) stopped = true;
        await tick();
      },
      () => stopped,
    );
    expect(seen).toEqual([1, 2]);
  });
});
