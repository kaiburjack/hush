import { describe, expect, it } from "vitest";
import type { AppConfig } from "../api";
import { testConfig } from "../test/server";
import { generateLinkKey, sealEnvelope, textEnvelopeBytes } from "../crypto/envelope";
import { createLimit, maxTextBytes, replyLimit, sealedTextBytes, signInLimit } from "./limits";

const cfg = (over: { limits?: Partial<AppConfig["limits"]>; auth?: boolean; user?: boolean }) => {
  const base = testConfig();
  return {
    ...base,
    auth: { ...base.auth, enabled: over.auth ?? true },
    user: over.user ? ({ email: "a@example.com" } as AppConfig["user"]) : null,
    limits: { ...base.limits, maxSecretBytes: 65536, maxSecretBytesSignedIn: 1 << 20, ...over.limits },
  };
};

describe("text limits", () => {
  it("new secrets and replies both use the caller's limit (anonymous when signed out)", () => {
    const anon = cfg({});
    expect(createLimit(anon)).toBe(65536);
    expect(replyLimit(anon)).toBe(65536);
    const signedIn = cfg({ user: true, limits: { maxSecretBytes: 1 << 20 } });
    expect(createLimit(signedIn)).toBe(1 << 20);
    expect(replyLimit(signedIn)).toBe(1 << 20);
  });

  it("offers signing in only when signed out, sign-in exists, and it raises the limit", () => {
    expect(signInLimit(cfg({}))).toBe(1 << 20);
    expect(signInLimit(cfg({ user: true, limits: { maxSecretBytes: 1 << 20 } }))).toBeNull();
    expect(signInLimit(cfg({ auth: false }))).toBeNull();
    expect(signInLimit(cfg({ limits: { maxSecretBytesSignedIn: 65536 } }))).toBeNull();
  });

  it("an older server without maxSecretBytesSignedIn: maxSecretBytes applies everywhere", () => {
    const older = cfg({ limits: { maxSecretBytesSignedIn: undefined } });
    expect(createLimit(older)).toBe(65536);
    expect(replyLimit(older)).toBe(65536);
    expect(signInLimit(older)).toBeNull();
  });
});

describe("text size as sealed (JSON escapes count)", () => {
  const samples: [string, string, number][] = [
    ["empty", "", 0],
    ["ASCII", "hello", 5],
    ["quotes", '"a"', 5],
    ["backslashes", "\\\\", 4],
    ["newlines and tabs", "a\nb\tc\r", 9],
    ["control characters", "\u0000\u0001\u001f", 18],
    ["DEL and C1 controls are not escaped", "\u007f\u0085", 3],
    ["multi-byte UTF-8", "äöü€😀", 13],
    ["line/paragraph separators", "\u2028\u2029", 6],
    ["lone surrogate (escaped by JSON.stringify)", "\ud800", 6],
  ];
  for (const [what, text, bytes] of samples) {
    it(`${what}: counted as in the sealed JSON`, async () => {
      expect(sealedTextBytes(text)).toBe(bytes);
      // Exactly the envelope sealEnvelope produces, with and without a password.
      for (const pw of [undefined, "pw"]) {
        const { envelope } = await sealEnvelope({ v: 1, type: "text", text }, generateLinkKey(), pw);
        expect(textEnvelopeBytes(text, pw !== undefined)).toBe(envelope.length);
      }
    });
  }

  it("the limit leaves exactly the envelope overhead (with a password's salt)", () => {
    expect(maxTextBytes(300)).toBe(223);
    expect(maxTextBytes(50)).toBe(0);
    expect(textEnvelopeBytes("x".repeat(maxTextBytes(4096)), true)).toBe(4096);
  });

  it("near the limit, escapes decide: the raw length alone would let these through", () => {
    const max = maxTextBytes(4096); // 4019
    const fits = (t: string) => sealedTextBytes(t) <= max;
    expect(fits("x".repeat(max))).toBe(true);
    expect(fits("x".repeat(max + 1))).toBe(false);
    expect(fits('"'.repeat(2009) + "x")).toBe(true); // 4019
    expect(fits('"'.repeat(2010))).toBe(false); // 4020, though only 2010 raw bytes
    expect(fits("\\".repeat(2010))).toBe(false);
    expect(fits("\n".repeat(2010))).toBe(false);
    expect(fits("\u0001".repeat(669) + "xxxxx")).toBe(true); // 6 bytes each: 4014 + 5
    expect(fits("\u0001".repeat(670))).toBe(false); // 4020 bytes from 670 raw
  });
});
