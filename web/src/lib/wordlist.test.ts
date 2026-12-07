/**
 * The word list as served and loaded (DESIGN §4.13, §2.12): fetched as data with integrity, from
 * the bundle's own origin; the CC BY attribution travels inside the file and is skipped; a load
 * that hangs times out; a failed load is retried, a good one is kept.
 */
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { afterEach, describe, expect, it, vi } from "vitest";
import { SERVED_HEADER, readWordlist, servedWordlist } from "./wordlistSource";

// A build's view of the virtual module: a file name and its SHA-384 (dev and tests get a loader).
vi.mock("virtual:hush-wordlist", () => ({ wordlist: { file: "wordlist-AbCdEf0123.txt", integrity: "sha384-test" } }));

const root = resolve(import.meta.dirname, "../../..");
const fixture = JSON.parse(readFileSync(resolve(root, "testdata/passgen-vectors.json"), "utf8")) as { wordlist: { wordsSha256: string } };
const served = servedWordlist();

/** A fresh copy of the module (its cache is module state). */
async function freshLoader() {
  vi.resetModules();
  return await import("./wordlist");
}

/** A fetch that never answers until its signal aborts (a stalled connection). */
function hangingFetch() {
  return vi.fn(
    (_url: URL, init?: RequestInit) =>
      new Promise<Response>((_, reject) => {
        init?.signal?.addEventListener("abort", () => reject(init.signal!.reason as Error));
      }),
  );
}

afterEach(() => {
  vi.useRealTimers();
  vi.unstubAllGlobals();
});

describe("the served file", () => {
  it("is pinned: the attribution, then the EFF words in order", () => {
    // Changing the header or the words changes the file's hash, name and integrity: on purpose only.
    expect(createHash("sha256").update(served).digest("hex")).toBe("d58edd01be1ff8a4ca88c9a7608ac83a0fd40e729d331a3e2031ee2eacbfd7c4");
    expect(served.startsWith(SERVED_HEADER)).toBe(true);
    for (const part of [
      "EFF Large Wordlist for Passphrases",
      "Electronic Frontier Foundation",
      "https://www.eff.org/files/2016/07/18/eff_large_wordlist.txt",
      "Creative Commons Attribution 3.0 United States (CC BY 3.0 US)",
      "https://creativecommons.org/licenses/by/3.0/us/",
      "dice numbers are left out",
    ]) {
      expect(SERVED_HEADER).toContain(part);
    }
    expect(SERVED_HEADER.split("\n").slice(0, -1).every((l) => l.startsWith("#"))).toBe(true);
    const words = served.slice(SERVED_HEADER.length, -1);
    expect(createHash("sha256").update(words).digest("hex")).toBe(fixture.wordlist.wordsSha256);
  });

  it("parses to the words, skipping the attribution; anything else is refused", async () => {
    const { parseServedWordlist } = await freshLoader();
    expect(parseServedWordlist(served)).toEqual(readWordlist());
    expect(parseServedWordlist(served.slice(SERVED_HEADER.length))).toEqual(readWordlist()); // header optional
    for (const bad of [
      served.slice(0, -1), // no final newline
      served.replace("\nabacus\n", "\n"), // a word short
      served.replace("\nabacus\n", "\nabdomen\n"), // a duplicate
      served.replace("\nabacus\n", "\nAbacus\n"), // not a–z
      served + "extra\n",
      served.replace("\nabacus\n", "\n# abacus\n"), // a comment after the words started
    ]) {
      expect(() => parseServedWordlist(bad)).toThrow(/wordlist/);
    }
  });
});

describe("loadWordlist", () => {
  it("fetches the file next to the bundle with integrity and no credentials, once", async () => {
    const fetch = vi.fn(async () => new Response(served));
    vi.stubGlobal("fetch", fetch);
    const { loadWordlist } = await freshLoader();
    const words = await loadWordlist();
    expect(words).toHaveLength(7776);
    expect(Object.isFrozen(words)).toBe(true);
    expect(await loadWordlist()).toBe(words); // kept
    expect(fetch).toHaveBeenCalledTimes(1);
    const [url, init] = fetch.mock.calls[0]! as unknown as [URL, RequestInit];
    expect(url.href).toBe(new URL("wordlist-AbCdEf0123.txt", new URL("./wordlist.ts", import.meta.url)).href);
    expect(init).toMatchObject({ integrity: "sha384-test", credentials: "omit" });
  });

  it("a load that never settles times out; the next call tries again", async () => {
    vi.useFakeTimers();
    const fetch = hangingFetch();
    vi.stubGlobal("fetch", fetch);
    const { loadWordlist, LOAD_TIMEOUT_MS } = await freshLoader();
    const first = loadWordlist();
    const settled = vi.fn();
    first.then(settled, settled);
    await vi.advanceTimersByTimeAsync(LOAD_TIMEOUT_MS - 1);
    expect(settled).not.toHaveBeenCalled();
    expect(loadWordlist()).toBe(first); // still the same attempt
    await vi.advanceTimersByTimeAsync(1);
    await expect(first).rejects.toThrow("timed out");
    expect(fetch.mock.calls[0]![1]!.signal!.aborted).toBe(true); // the request is cancelled too

    fetch.mockImplementation(async () => new Response(served));
    await expect(loadWordlist()).resolves.toHaveLength(7776);
    expect(fetch).toHaveBeenCalledTimes(2);
  });

  it("a failed load (HTTP error, integrity, bad content) is not remembered", async () => {
    const fetch = vi
      .fn<(u: URL, i?: RequestInit) => Promise<Response>>()
      .mockResolvedValueOnce(new Response("gone", { status: 404 }))
      .mockRejectedValueOnce(new TypeError("Failed to fetch (integrity)"))
      .mockResolvedValueOnce(new Response("abacus\n"))
      .mockResolvedValueOnce(new Response(served));
    vi.stubGlobal("fetch", fetch);
    const { loadWordlist } = await freshLoader();
    await expect(loadWordlist()).rejects.toThrow("HTTP 404");
    await expect(loadWordlist()).rejects.toThrow("integrity");
    await expect(loadWordlist()).rejects.toThrow("incomplete");
    await expect(loadWordlist()).resolves.toHaveLength(7776);
    expect(fetch).toHaveBeenCalledTimes(4);
  });
});
