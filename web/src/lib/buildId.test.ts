import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { describe, expect, it } from "vitest";
import { buildIdOf, distAssets, distBuildId, withBuildMeta } from "./buildId";

const fixture = resolve(import.meta.dirname, "../../../testdata/buildid");

describe("build ID (same as internal/server/assets.go)", () => {
  it("gives testdata/buildid's pinned ID, which the Go test checks too", () => {
    expect(distAssets(fixture).map((f) => f.path).sort()).toEqual([
      "assets/Zeta-1.js",
      "assets/app-1.css",
      "assets/app-1.js",
      "assets/nested/icon-1.svg",
    ]);
    expect(distBuildId(fixture)).toBe(readFileSync(resolve(fixture, "build-id.txt"), "utf8").trim());
  });

  it("depends on names and bytes, not on listing order; no assets is SHA-256 of nothing", () => {
    const a = { path: "assets/a.js", bytes: new Uint8Array([1]) };
    const b = { path: "assets/B.js", bytes: new Uint8Array([2]) };
    expect(buildIdOf([a, b])).toBe(buildIdOf([b, a]));
    expect(buildIdOf([a, b])).not.toBe(buildIdOf([a, { ...b, bytes: new Uint8Array([3]) }]));
    expect(buildIdOf([a, b])).not.toBe(buildIdOf([a, { ...b, path: "assets/C.js" }]));
    expect(buildIdOf([])).toBe("e3b0c44298fc");
    expect(distBuildId(resolve(fixture, "assets/nested"))).toBe("e3b0c44298fc");
  });

  it("writes exactly one meta tag into the head", () => {
    const html = '<html><head><title>x</title><meta content="old" name="hush-build"></head><body></body></html>';
    const out = withBuildMeta(html, "0123456789ab");
    expect(out).toBe('<html><head><title>x</title><meta name="hush-build" content="0123456789ab"></head><body></body></html>');
    expect(withBuildMeta(out, "0123456789ab")).toBe(out);
    expect(() => withBuildMeta("<p>no head</p>", "x")).toThrow(/head/);
  });
});
