/**
 * Strict JSON (docs/DESIGN.md §1.2): the cases in testdata/strict-json.json, which
 * internal/hushcrypto (and so hush-cli) is tested against too, so both read decrypted JSON alike.
 */
import { readFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import { b64uDecode } from "./encoding";
import { DecryptError, parsePayload } from "./envelope";
import { MAX_JSON_DEPTH, foldName, parseStrictJSON, parseStrictJSONText } from "./strictjson";

interface Case {
  name: string;
  text?: string;
  b64u: string;
  strict: boolean;
  object: boolean;
  payload: "text" | "file" | "reject";
}

const root = resolve(dirname(fileURLToPath(import.meta.url)), "../../..");
const cases = (JSON.parse(readFileSync(resolve(root, "testdata/strict-json.json"), "utf8")) as { cases: Case[] }).cases;

const strictOK = (b: Uint8Array) => {
  try {
    parseStrictJSON(b);
    return true;
  } catch {
    return false;
  }
};
const objectOK = (b: Uint8Array) => {
  try {
    const v = parseStrictJSON(b);
    return typeof v === "object" && v !== null && !Array.isArray(v);
  } catch {
    return false;
  }
};
const payloadKind = (b: Uint8Array) => {
  try {
    return parsePayload(b).type;
  } catch (e) {
    expect(e).toBeInstanceOf(DecryptError);
    return "reject";
  }
};

describe("strict JSON: the cases shared with Go (testdata/strict-json.json)", () => {
  it("has cases", () => expect(cases.length).toBeGreaterThan(20));

  it.each(cases.map((c) => [c.name, c] as const))("%s", (_n, c) => {
    const bytes = b64uDecode(c.b64u);
    if (c.text !== undefined) expect(new TextEncoder().encode(c.text)).toEqual(bytes);
    expect({ strict: strictOK(bytes), object: objectOK(bytes), payload: payloadKind(bytes) }).toEqual({
      strict: c.strict,
      object: c.object,
      payload: c.payload,
    });
  });
});

describe("strict JSON details", () => {
  it("folds names as Go's strings.ToLower does (one code point at a time)", () => {
    expect(foldName("Text")).toBe("text");
    expect(foldName("K")).toBe("k"); // KELVIN SIGN
    expect(foldName("İ")).toBe("i"); // JS's full mapping would give "i̇"
    expect(foldName("Σ")).toBe("σ");
    expect(foldName("ß")).toBe("ß");
    expect(foldName("\uD800")).toBe("�");
  });

  it("refuses lone surrogates in parsed text (they have no UTF-8 form)", () => {
    expect(() => parseStrictJSONText('{"a":"\uD800"}')).toThrow();
    expect(parseStrictJSONText('{"a":"😀"}')).toEqual({ a: "😀" });
  });

  it("limits nesting to MAX_JSON_DEPTH", () => {
    expect(() => parseStrictJSONText("[".repeat(MAX_JSON_DEPTH) + "]".repeat(MAX_JSON_DEPTH))).not.toThrow();
    expect(() => parseStrictJSONText("[".repeat(MAX_JSON_DEPTH + 1) + "]".repeat(MAX_JSON_DEPTH + 1))).toThrow();
  });

  it("checks names in nested objects and arrays, but not string values that look like names", () => {
    expect(() => parseStrictJSONText('{"a":[{"x":1,"X":2}]}')).toThrow();
    expect(() => parseStrictJSONText('{"a":{"b":1},"b":2}')).not.toThrow();
    expect(() => parseStrictJSONText('{"a":"\\",\\"a\\":","b":1}')).not.toThrow();
    expect(() => parseStrictJSONText('{"a\\u0041":1,"aa":2}')).toThrow();
  });
});
