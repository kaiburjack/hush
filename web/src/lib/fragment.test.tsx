// @vitest-environment jsdom
import { act, cleanup, renderHook } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { b64uEncode } from "../crypto/encoding";
import { generateLinkKey } from "../crypto/envelope";
import { keyFromFragment, keyFromPaste, trimAsciiWhitespace, useSecretFragment } from "./fragment";

function visit(url: string) {
  window.history.replaceState(null, "", url);
}

beforeEach(() => {
  sessionStorage.clear();
  visit("/");
});
afterEach(() => {
  // Unmount: a mounted hook keeps listening for hash changes.
  cleanup();
  vi.restoreAllMocks();
});

describe("useSecretFragment", () => {
  it("returns the fragment and strips it from the address bar and history entry", () => {
    visit("/s/abc123?x=1#the-key");
    const replace = vi.spyOn(window.history, "replaceState");
    const { result } = renderHook(() => useSecretFragment());
    expect(result.current).toBe("the-key");
    expect(window.location.hash).toBe("");
    expect(window.location.pathname + window.location.search).toBe("/s/abc123?x=1");
    expect(replace).toHaveBeenCalledTimes(1);
  });

  it("keeps a per-path, per-tab copy so a reload still works", () => {
    visit("/s/abc123#k1");
    renderHook(() => useSecretFragment());
    expect(sessionStorage.getItem("hush:frag:/s/abc123")).toBe("k1");
    // "Reload": same path, no fragment anymore.
    visit("/s/abc123");
    const { result } = renderHook(() => useSecretFragment());
    expect(result.current).toBe("k1");
  });

  it("does not leak a stored fragment to a different path", () => {
    visit("/s/one#k-one");
    renderHook(() => useSecretFragment());
    visit("/s/two");
    expect(renderHook(() => useSecretFragment()).result.current).toBe("");
  });

  it("a new fragment replaces the stored one", () => {
    visit("/receipt#old");
    renderHook(() => useSecretFragment());
    visit("/receipt#new");
    expect(renderHook(() => useSecretFragment()).result.current).toBe("new");
    expect(sessionStorage.getItem("hush:frag:/receipt")).toBe("new");
  });

  it("is stable across re-renders while the URL has no new fragment", () => {
    visit("/inbox/x#abc");
    const { result, rerender } = renderHook(() => useSecretFragment());
    rerender();
    rerender();
    expect(result.current).toBe("abc");
    expect(window.location.hash).toBe("");
  });

  it("consumes a fragment added later (hashchange): the value updates and the address bar is stripped", () => {
    const valid = (raw: string) => raw.startsWith("key-");
    visit("/s/later");
    const { result } = renderHook(() => useSecretFragment(valid));
    expect(result.current).toBe("");
    act(() => {
      visit("/s/later#key-1");
      window.dispatchEvent(new HashChangeEvent("hashchange"));
    });
    expect(result.current).toBe("key-1");
    expect(window.location.hash).toBe("");
    expect(sessionStorage.getItem("hush:frag:/s/later")).toBe("key-1");
    // Also via popstate (back/forward, or a router navigation that re-renders).
    act(() => {
      visit("/s/later#key-2");
      window.dispatchEvent(new PopStateEvent("popstate"));
    });
    expect(result.current).toBe("key-2");
    expect(window.location.hash).toBe("");
  });

  it("after mount, leaves an in-page anchor alone (not a key)", () => {
    const valid = (raw: string) => raw.startsWith("key-");
    visit("/s/anchor#key-1");
    const { result } = renderHook(() => useSecretFragment(valid));
    act(() => {
      visit("/s/anchor#main");
      window.dispatchEvent(new HashChangeEvent("hashchange"));
    });
    expect(result.current).toBe("key-1");
    expect(window.location.hash).toBe("#main");
  });

  it("follows the page to another path: that path's fragment or stored copy", () => {
    visit("/s/one#k-one");
    const { result, rerender } = renderHook(() => useSecretFragment());
    visit("/s/two#k-two");
    rerender();
    expect(result.current).toBe("k-two");
    expect(window.location.hash).toBe("");
    visit("/s/one");
    rerender();
    expect(result.current).toBe("k-one");
  });

  it("returns empty when there is no fragment and nothing stored", () => {
    visit("/s/none");
    expect(renderHook(() => useSecretFragment()).result.current).toBe("");
  });

  it("still returns the fragment (and strips it) when sessionStorage is unavailable", () => {
    vi.spyOn(Storage.prototype, "setItem").mockImplementation(() => {
      throw new DOMException("quota", "QuotaExceededError");
    });
    vi.spyOn(Storage.prototype, "getItem").mockImplementation(() => {
      throw new DOMException("denied", "SecurityError");
    });
    visit("/s/abc#k");
    expect(renderHook(() => useSecretFragment()).result.current).toBe("k");
    expect(window.location.hash).toBe("");
    visit("/s/abc");
    expect(renderHook(() => useSecretFragment()).result.current).toBe("");
  });

  it("preserves existing history state when stripping", () => {
    window.history.replaceState({ idx: 3, key: "router" }, "", "/s/x#k");
    renderHook(() => useSecretFragment());
    expect(window.history.state).toEqual({ idx: 3, key: "router" });
  });
});

describe("useSecretFragment with a validator", () => {
  const isKey = (s: string) => /^[A-Za-z0-9_-]{43}$/.test(s);
  const KEY = "a".repeat(43);

  it("an invalid fragment (e.g. #main from a skip link) never replaces a stored key", () => {
    visit(`/s/abc#${KEY}`);
    renderHook(() => useSecretFragment(isKey));
    visit("/s/abc#main");
    const { result } = renderHook(() => useSecretFragment(isKey));
    expect(result.current).toBe(KEY);
    expect(sessionStorage.getItem("hush:frag:/s/abc")).toBe(KEY);
    expect(window.location.hash).toBe("");
  });

  it("an invalid fragment with nothing stored is returned (so the page can explain) but not stored", () => {
    visit("/s/abc#short");
    const { result } = renderHook(() => useSecretFragment(isKey));
    expect(result.current).toBe("short");
    expect(sessionStorage.getItem("hush:frag:/s/abc")).toBeNull();
  });

  it("a new valid fragment replaces the stored one", () => {
    visit(`/s/abc#${KEY}`);
    renderHook(() => useSecretFragment(isKey));
    const other = "b".repeat(43);
    visit(`/s/abc#${other}`);
    const { result } = renderHook(() => useSecretFragment(isKey));
    expect(result.current).toBe(other);
  });
});

describe("pasted keys and fragments (W5 item 3: one strict base64url rule)", () => {
  const key = generateLinkKey();
  const k = b64uEncode(key);

  it("trims only ASCII whitespace", () => {
    expect(trimAsciiWhitespace(" \t\r\n\fx \n")).toBe("x");
    expect(trimAsciiWhitespace("\u00a0x\u00a0")).toBe("\u00a0x\u00a0");
    expect(trimAsciiWhitespace("\ufeffx")).toBe("\ufeffx");
    expect(trimAsciiWhitespace("\u2003x")).toBe("\u2003x");
  });

  it("accepts a bare key or a whole link, trimmed as a whole", () => {
    expect(keyFromPaste(k)).toEqual(key);
    expect(keyFromPaste(`  ${k}\n`)).toEqual(key);
    expect(keyFromPaste(`https://hush.example/s/abc#${k}`)).toEqual(key);
    expect(keyFromPaste(`\thttps://hush.example/s/abc#${k}  \r\n`)).toEqual(key);
  });

  it("refuses whitespace inside, NBSP/BOM, padding, other alphabets and non-canonical keys", () => {
    for (const bad of [
      `https://hush.example/s/abc# ${k}`,
      `${k.slice(0, 10)} ${k.slice(10)}`,
      `\u00a0${k}`,
      `${k}\u00a0`,
      `\ufeff${k}`,
      `${k}=`,
      k.replace(/-/g, "+").replace(/_/g, "/") === k ? `${k.slice(0, -1)}+` : k.replace(/-/g, "+").replace(/_/g, "/"),
      // 32 bytes = 43 chars; the last char carries 2 spare bits that must be zero.
      k.slice(0, -1) + (k.endsWith("A") ? "B" : String.fromCharCode(k.charCodeAt(42) ^ 1)),
      k.slice(0, -1),
      k + "AA",
      "",
    ]) {
      expect(keyFromPaste(bad), JSON.stringify(bad)).toBeNull();
    }
  });

  it("reads fragments strictly, without trimming", () => {
    expect(keyFromFragment(`#${k}`)).toEqual(key);
    expect(keyFromFragment(k)).toEqual(key);
    expect(keyFromFragment(`${k} `)).toBeNull();
    expect(keyFromFragment(`${k}%20`)).toBeNull();
    expect(keyFromFragment("")).toBeNull();
    expect(keyFromFragment("#main")).toBeNull();
  });
});
