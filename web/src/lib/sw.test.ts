/** The service worker's registration (src/lib/sw.ts): its Trusted Types policy names one URL only. */
import { describe, expect, it, vi } from "vitest";
import { SW_POLICY, SW_URL, swScriptURL } from "./sw";

describe("swScriptURL", () => {
  it("is the plain URL without Trusted Types", () => {
    expect(swScriptURL(undefined)).toBe(SW_URL);
  });

  it("comes from the hush-sw policy, which refuses any other URL", () => {
    let rules: { createScriptURL(url: string): string } | undefined;
    const createPolicy = vi.fn((_name: string, r: typeof rules) => {
      rules = r;
      return { createScriptURL: (u: string) => ({ trusted: r!.createScriptURL(u) }) };
    });
    expect(swScriptURL({ createPolicy })).toEqual({ trusted: SW_URL });
    expect(createPolicy).toHaveBeenCalledWith(SW_POLICY, expect.anything());
    for (const bad of ["/sw.js?x", "https://evil.example/sw.js", "//evil.example/sw.js", "/assets/sw.js", "data:text/javascript,1"]) {
      expect(() => rules!.createScriptURL(bad), bad).toThrow(TypeError);
    }
  });
});
